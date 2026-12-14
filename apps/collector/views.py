from datetime import timedelta
import hashlib
import logging
from django.utils import timezone
from rest_framework import viewsets, status, generics
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.parsers import MultiPartParser, FormParser
from rest_framework.permissions import IsAuthenticated, IsAdminUser
from rest_framework.throttling import ScopedRateThrottle
from django_filters.rest_framework import DjangoFilterBackend

from apps.core.models import AuditLog
from apps.core.utils import get_client_ip
from .models import (
    DataSource, RawLogFile, ConnectionRecord, RADIUSRecord,
    DNSRecord, HTTPRecord, SSLRecord, NoticeRecord, WeirdRecord, DHCPRecord
)
from .serializers import (
    DataSourceSerializer, DataSourceCreateSerializer, DataSourceDetailSerializer,
    RawLogFileSerializer, ConnectionRecordSerializer, ConnectionRecordDetailSerializer,
    RADIUSRecordSerializer, LogUploadSerializer,
    DNSRecordSerializer, HTTPRecordSerializer, SSLRecordSerializer,
    NoticeRecordSerializer, WeirdRecordSerializer, DHCPRecordSerializer
)
from .tasks import process_log_file

logger = logging.getLogger(__name__)


class UploadThrottle(ScopedRateThrottle):
    scope = 'upload'


class DataSourceViewSet(viewsets.ModelViewSet):
    """ViewSet for managing data sources (sensors/collectors)"""
    queryset = DataSource.objects.all()
    permission_classes = [IsAuthenticated, IsAdminUser]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['source_type', 'is_active']
    
    def get_serializer_class(self):
        if self.action == 'create':
            return DataSourceCreateSerializer
        elif self.action == 'retrieve':
            return DataSourceDetailSerializer
        return DataSourceSerializer
    
    def perform_create(self, serializer):
        instance = serializer.save()
        AuditLog.objects.create(
            user=self.request.user,
            action_type=AuditLog.ActionTypes.USER_ACTION,
            description=f"Created data source: {instance.name}",
            ip_address=get_client_ip(self.request),
            response_data={'data_source_id': str(instance.id)}
        )
    
    @action(detail=True, methods=['post'])
    def regenerate_api_key(self, request, pk=None):
        import secrets
        source = self.get_object()
        old_key_prefix = source.api_key[:8] if source.api_key else 'none'
        source.api_key = secrets.token_urlsafe(32)
        source.save()
        AuditLog.objects.create(
            user=request.user,
            action_type=AuditLog.ActionTypes.CONFIG_CHANGED,
            description=f"Regenerated API key for data source: {source.name}",
            ip_address=get_client_ip(request),
            request_data={'old_key_prefix': old_key_prefix}
        )
        return Response({
            'message': 'API key regenerated successfully',
            'api_key': source.api_key,
            'warning': 'Save this key - it cannot be retrieved later!'
        })
    
    @action(detail=True, methods=['get'])
    def statistics(self, request, pk=None):
        source = self.get_object()
        files = source.log_files.all()
        total_files = files.count()
        processed_files = files.filter(status='PROCESSED').count()
        failed_files = files.filter(status='FAILED').count()
        total_records = sum(f.records_count for f in files.filter(status='PROCESSED'))
        return Response({
            'data_source': source.name,
            'total_files': total_files,
            'processed_files': processed_files,
            'failed_files': failed_files,
            'pending_files': total_files - processed_files - failed_files,
            'total_records': total_records,
            'last_seen': source.last_seen,
        })

    @action(detail=False, methods=['get'])
    def status(self, request):
        """
        Return online/offline status for all data sources.
        A sensor is considered online if its last_seen is within the last 5 minutes.
        """
        threshold = timedelta(minutes=5)
        now = timezone.now()
        sources = self.get_queryset()
        data = []
        for ds in sources:
            is_online = ds.last_seen and (now - ds.last_seen) <= threshold
            data.append({
                'id': str(ds.id),
                'name': ds.name,
                'source_type': ds.source_type,
                'is_active': ds.is_active,
                'last_seen': ds.last_seen.isoformat() if ds.last_seen else None,
                'is_online': is_online,
                'location': ds.location,
            })
        return Response(data)


class LogUploadView(APIView):
    """
    API endpoint for uploading log files
    Implements FR-03: Support specified tools (Zeek, Wireshark, tcpdump, RADIUS)
    """
    parser_classes = [MultiPartParser, FormParser]
    permission_classes = [IsAuthenticated]
    throttle_classes = [UploadThrottle]
    
    def post(self, request):
        serializer = LogUploadSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
        
        uploaded_file = serializer.validated_data['file']
        source_type = serializer.validated_data['source_type']
        description = serializer.validated_data.get('description', '')
        
        api_key = request.headers.get('X-API-Key', '')
        if api_key:
            try:
                data_source = DataSource.objects.get(api_key=api_key, is_active=True)
                data_source.last_seen = timezone.now()
                data_source.save(update_fields=['last_seen'])
            except DataSource.DoesNotExist:
                return Response({'error': 'Invalid API key'}, status=status.HTTP_401_UNAUTHORIZED)
        else:
            data_source, _ = DataSource.objects.get_or_create(
                name='Incident Log',
                defaults={
                    'source_type': source_type,
                    'api_key': 'manual_upload_default',
                    'description': 'Files uploaded via web interface'
                }
            )
        
        file_content = uploaded_file.read()
        file_hash = hashlib.sha256(file_content).hexdigest()
        uploaded_file.seek(0)
        
        if RawLogFile.objects.filter(file_hash=file_hash).exists():
            return Response(
                {'error': 'Duplicate file', 'message': 'This file has already been uploaded', 'file_hash': file_hash},
                status=status.HTTP_409_CONFLICT
            )
        
        log_file = RawLogFile.objects.create(
            data_source=data_source,
            file_name=uploaded_file.name,
            file_path=uploaded_file,
            file_size=uploaded_file.size,
            file_hash=file_hash,
            status=RawLogFile.Status.UPLOADED,
            metadata={
                'source_type': source_type,
                'description': description,
                'uploaded_by': request.user.username,
                'upload_ip': get_client_ip(request),
            }
        )
        
        AuditLog.objects.create(
            user=request.user,
            action_type=AuditLog.ActionTypes.DATA_UPLOAD,
            description=f"Log file uploaded: {uploaded_file.name}",
            ip_address=get_client_ip(request),
            request_data={'file_name': uploaded_file.name, 'file_size': uploaded_file.size, 'source_type': source_type},
            response_data={'log_file_id': str(log_file.id), 'file_hash': file_hash}
        )
        
        process_log_file.delay(str(log_file.id))
        logger.info(f"Log file uploaded: {log_file.id} by {request.user.username}")
        
        return Response({
            'success': True,
            'message': 'File uploaded successfully',
            'data': {
                'log_file_id': str(log_file.id),
                'file_name': log_file.file_name,
                'file_hash': file_hash,
                'status': 'PROCESSING',
            }
        }, status=status.HTTP_201_CREATED)


class RawLogFileViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = RawLogFile.objects.all()
    serializer_class = RawLogFileSerializer
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['status', 'data_source']
    
    def get_queryset(self):
        return super().get_queryset().select_related('data_source')
    
    @action(detail=True, methods=['post'])
    def reprocess(self, request, pk=None):
        log_file = self.get_object()
        if log_file.status == RawLogFile.Status.PROCESSING:
            return Response({'error': 'File is already being processed'}, status=status.HTTP_400_BAD_REQUEST)
        log_file.status = RawLogFile.Status.UPLOADED
        log_file.error_message = ''
        log_file.retry_count += 1
        log_file.save()
        process_log_file.delay(str(log_file.id))
        return Response({'message': 'Reprocessing started', 'log_file_id': str(log_file.id), 'status': 'PROCESSING'})
    
    @action(detail=True, methods=['get'])
    def status(self, request, pk=None):
        log_file = self.get_object()
        return Response({
            'id': str(log_file.id),
            'file_name': log_file.file_name,
            'status': log_file.status,
            'records_count': log_file.records_count,
            'processing_started_at': log_file.processing_started_at,
            'processing_completed_at': log_file.processing_completed_at,
            'error_message': log_file.error_message,
            'retry_count': log_file.retry_count,
        })


class ConnectionRecordViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = ConnectionRecord.objects.all()
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['proto', 'service', 'conn_state', 'log_file', 'orig_l2_addr_hash', 'resp_l2_addr_hash']
    
    def get_serializer_class(self):
        return ConnectionRecordDetailSerializer if self.action == 'retrieve' else ConnectionRecordSerializer
    
    def get_queryset(self):
        queryset = super().get_queryset()
        start_time = self.request.query_params.get('start_time')
        end_time = self.request.query_params.get('end_time')
        if start_time:
            queryset = queryset.filter(ts__gte=float(start_time))
        if end_time:
            queryset = queryset.filter(ts__lte=float(end_time))
        orig_h = self.request.query_params.get('orig_h_hash')
        resp_h = self.request.query_params.get('resp_h_hash')
        if orig_h:
            queryset = queryset.filter(orig_h_hash=orig_h)
        if resp_h:
            queryset = queryset.filter(resp_h_hash=resp_h)
        orig_mac = self.request.query_params.get('orig_mac_hash')
        resp_mac = self.request.query_params.get('resp_mac_hash')
        if orig_mac:
            queryset = queryset.filter(orig_l2_addr_hash=orig_mac)
        if resp_mac:
            queryset = queryset.filter(resp_l2_addr_hash=resp_mac)
        return queryset.order_by('-ts')


class RADIUSRecordViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = RADIUSRecord.objects.all()
    serializer_class = RADIUSRecordSerializer
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['event_type', 'user_hash', 'mac_hash']
    
    def get_queryset(self):
        queryset = super().get_queryset()
        start_time = self.request.query_params.get('start_time')
        end_time = self.request.query_params.get('end_time')
        if start_time:
            queryset = queryset.filter(timestamp__gte=start_time)
        if end_time:
            queryset = queryset.filter(timestamp__lte=end_time)
        return queryset.order_by('-timestamp')


# =============================================================================
# New ViewSets for additional Zeek log types
# =============================================================================

class DNSRecordViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = DNSRecord.objects.all()
    serializer_class = DNSRecordSerializer
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['proto', 'qtype_name', 'rcode_name', 'rejected']
    
    def get_queryset(self):
        queryset = super().get_queryset()
        start_time = self.request.query_params.get('start_time')
        end_time = self.request.query_params.get('end_time')
        if start_time:
            queryset = queryset.filter(ts__gte=float(start_time))
        if end_time:
            queryset = queryset.filter(ts__lte=float(end_time))
        orig_h = self.request.query_params.get('orig_h_hash')
        resp_h = self.request.query_params.get('resp_h_hash')
        if orig_h:
            queryset = queryset.filter(orig_h_hash=orig_h)
        if resp_h:
            queryset = queryset.filter(resp_h_hash=resp_h)
        query_hash = self.request.query_params.get('query_hash')
        if query_hash:
            queryset = queryset.filter(query_hash=query_hash)
        return queryset.order_by('-ts')


class HTTPRecordViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = HTTPRecord.objects.all()
    serializer_class = HTTPRecordSerializer
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['method', 'status_code']
    
    def get_queryset(self):
        queryset = super().get_queryset()
        start_time = self.request.query_params.get('start_time')
        end_time = self.request.query_params.get('end_time')
        if start_time:
            queryset = queryset.filter(ts__gte=float(start_time))
        if end_time:
            queryset = queryset.filter(ts__lte=float(end_time))
        orig_h = self.request.query_params.get('orig_h_hash')
        resp_h = self.request.query_params.get('resp_h_hash')
        if orig_h:
            queryset = queryset.filter(orig_h_hash=orig_h)
        if resp_h:
            queryset = queryset.filter(resp_h_hash=resp_h)
        host_hash = self.request.query_params.get('host_hash')
        if host_hash:
            queryset = queryset.filter(host_hash=host_hash)
        return queryset.order_by('-ts')


class SSLRecordViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = SSLRecord.objects.all()
    serializer_class = SSLRecordSerializer
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['version', 'cipher', 'validation_status']
    
    def get_queryset(self):
        queryset = super().get_queryset()
        start_time = self.request.query_params.get('start_time')
        end_time = self.request.query_params.get('end_time')
        if start_time:
            queryset = queryset.filter(ts__gte=float(start_time))
        if end_time:
            queryset = queryset.filter(ts__lte=float(end_time))
        orig_h = self.request.query_params.get('orig_h_hash')
        resp_h = self.request.query_params.get('resp_h_hash')
        if orig_h:
            queryset = queryset.filter(orig_h_hash=orig_h)
        if resp_h:
            queryset = queryset.filter(resp_h_hash=resp_h)
        server_name_hash = self.request.query_params.get('server_name_hash')
        if server_name_hash:
            queryset = queryset.filter(server_name_hash=server_name_hash)
        return queryset.order_by('-ts')


class NoticeRecordViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = NoticeRecord.objects.all()
    serializer_class = NoticeRecordSerializer
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['note', 'dropped']
    
    def get_queryset(self):
        queryset = super().get_queryset()
        start_time = self.request.query_params.get('start_time')
        end_time = self.request.query_params.get('end_time')
        if start_time:
            queryset = queryset.filter(ts__gte=float(start_time))
        if end_time:
            queryset = queryset.filter(ts__lte=float(end_time))
        src_hash = self.request.query_params.get('src_hash')
        dst_hash = self.request.query_params.get('dst_hash')
        if src_hash:
            queryset = queryset.filter(src_hash=src_hash)
        if dst_hash:
            queryset = queryset.filter(dst_hash=dst_hash)
        return queryset.order_by('-ts')


class WeirdRecordViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = WeirdRecord.objects.all()
    serializer_class = WeirdRecordSerializer
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['name', 'peer']
    
    def get_queryset(self):
        queryset = super().get_queryset()
        start_time = self.request.query_params.get('start_time')
        end_time = self.request.query_params.get('end_time')
        if start_time:
            queryset = queryset.filter(ts__gte=float(start_time))
        if end_time:
            queryset = queryset.filter(ts__lte=float(end_time))
        orig_h = self.request.query_params.get('orig_h_hash')
        resp_h = self.request.query_params.get('resp_h_hash')
        if orig_h:
            queryset = queryset.filter(orig_h_hash=orig_h)
        if resp_h:
            queryset = queryset.filter(resp_h_hash=resp_h)
        return queryset.order_by('-ts')


class DHCPRecordViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = DHCPRecord.objects.all()
    serializer_class = DHCPRecordSerializer
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['msg_type']
    
    def get_queryset(self):
        queryset = super().get_queryset()
        start_time = self.request.query_params.get('start_time')
        end_time = self.request.query_params.get('end_time')
        if start_time:
            queryset = queryset.filter(ts__gte=float(start_time))
        if end_time:
            queryset = queryset.filter(ts__lte=float(end_time))
        mac_hash = self.request.query_params.get('mac_hash')
        assigned_ip_hash = self.request.query_params.get('assigned_ip_hash')
        if mac_hash:
            queryset = queryset.filter(mac_hash=mac_hash)
        if assigned_ip_hash:
            queryset = queryset.filter(assigned_ip_hash=assigned_ip_hash)
        return queryset.order_by('-ts')
    
class SensorHeartbeatView(APIView):
    permission_classes = [IsAuthenticated]  # or use API key
    def post(self, request):
        api_key = request.headers.get('X-API-Key')
        if not api_key:
            return Response({'error': 'API key required'}, status=401)
        try:
            ds = DataSource.objects.get(api_key=api_key, is_active=True)
            ds.last_seen = timezone.now()
            ds.save(update_fields=['last_seen'])
            return Response({'status': 'ok', 'last_seen': ds.last_seen.isoformat()})
        except DataSource.DoesNotExist:
            return Response({'error': 'Invalid API key'}, status=401)