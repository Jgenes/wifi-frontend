import logging
import hashlib
from datetime import timedelta

from django.db.models import Avg, Count, Q
from django.utils import timezone
from django.http import HttpResponse
from django.core.files.base import ContentFile

from rest_framework import viewsets, status, generics
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.parsers import MultiPartParser, FormParser
from rest_framework.permissions import IsAuthenticated, IsAdminUser
from rest_framework.throttling import UserRateThrottle

from django_filters.rest_framework import DjangoFilterBackend

from apps.collector.models import DataSource, RawLogFile, ConnectionRecord
from apps.analysis.models import Session, SessionFeatures, FlowFeatures
from apps.detection.models import Alert, MLModel, DetectionResult
from apps.core.models import AuditLog

from .serializers import (
    DataSourceSerializer, DataSourceCreateSerializer,
    RawLogFileSerializer, ConnectionRecordSerializer,
    SessionListSerializer, SessionDetailSerializer, SessionFeaturesSerializer,
    FlowFeaturesSerializer,
    AlertListSerializer, AlertDetailSerializer, AlertUpdateSerializer,
    MLModelSerializer, DetectionResultSerializer,
    LogUploadSerializer, DashboardStatsSerializer, DataExportSerializer
)

from apps.collector.tasks import process_log_file
from apps.detection.alert_manager import AlertManager

logger = logging.getLogger(__name__)


class UploadThrottle(UserRateThrottle):
    rate = '50/hour'


class DataSourceViewSet(viewsets.ModelViewSet):
    """
    ViewSet for managing data sources (sensors/collectors)
    """
    queryset = DataSource.objects.all()
    permission_classes = [IsAuthenticated, IsAdminUser]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['source_type', 'is_active']
    
    def get_serializer_class(self):
        if self.action == 'create':
            return DataSourceCreateSerializer
        return DataSourceSerializer
    
    @action(detail=True, methods=['post'])
    def regenerate_api_key(self, request, pk=None):
        """Regenerate API key for a data source"""
        import secrets
        source = self.get_object()
        source.api_key = secrets.token_urlsafe(32)
        source.save()
        
        return Response({
            'message': 'API key regenerated',
            'api_key': source.api_key
        })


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
        
        # Get or create data source for this upload
        api_key = request.headers.get('X-API-Key', '')
        
        if api_key:
            try:
                data_source = DataSource.objects.get(api_key=api_key, is_active=True)
                data_source.last_seen = timezone.now()
                data_source.save(update_fields=['last_seen'])
            except DataSource.DoesNotExist:
                return Response(
                    {'error': 'Invalid API key'},
                    status=status.HTTP_401_UNAUTHORIZED
                )
        else:
            # Use default manual upload source
            data_source, _ = DataSource.objects.get_or_create(
                name='Manual Upload',
                defaults={
                    'source_type': source_type,
                    'api_key': 'manual_upload_source',
                    'description': 'Files uploaded via web interface'
                }
            )
        
        # Calculate file hash
        file_content = uploaded_file.read()
        file_hash = hashlib.sha256(file_content).hexdigest()
        uploaded_file.seek(0)
        
        # Check for duplicate
        if RawLogFile.objects.filter(file_hash=file_hash).exists():
            return Response(
                {'error': 'File already uploaded', 'file_hash': file_hash},
                status=status.HTTP_409_CONFLICT
            )
        
        # Create log file record
        log_file = RawLogFile.objects.create(
            data_source=data_source,
            file_name=uploaded_file.name,
            file_path=uploaded_file,
            file_size=uploaded_file.size,
            file_hash=file_hash,
            status='UPLOADED',
            metadata={
                'source_type': source_type,
                'description': description,
                'uploaded_by': request.user.username,
                'upload_ip': self._get_client_ip(request),
            }
        )
        
        # Create audit log
        AuditLog.objects.create(
            user=request.user,
            action_type='DATA_UPLOAD',
            description=f"Log file uploaded: {uploaded_file.name}",
            ip_address=self._get_client_ip(request),
            request_data={
                'file_name': uploaded_file.name,
                'file_size': uploaded_file.size,
                'source_type': source_type,
            },
            response_data={
                'log_file_id': str(log_file.id),
                'file_hash': file_hash,
            }
        )
        
        # Trigger async processing
        process_log_file.delay(str(log_file.id))
        
        logger.info(f"Log file uploaded: {log_file.id} by {request.user.username}")
        
        return Response({
            'message': 'File uploaded successfully',
            'log_file_id': str(log_file.id),
            'file_hash': file_hash,
            'status': 'PROCESSING',
        }, status=status.HTTP_201_CREATED)
    
    def _get_client_ip(self, request):
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            return x_forwarded_for.split(',')[0].strip()
        return request.META.get('REMOTE_ADDR')


class RawLogFileViewSet(viewsets.ReadOnlyModelViewSet):
    """ViewSet for viewing uploaded log files"""
    queryset = RawLogFile.objects.all()
    serializer_class = RawLogFileSerializer
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['status', 'data_source']
    
    @action(detail=True, methods=['post'])
    def reprocess(self, request, pk=None):
        """Trigger reprocessing of a log file"""
        log_file = self.get_object()
        
        if log_file.status == 'PROCESSING':
            return Response(
                {'error': 'File is already being processed'},
                status=status.HTTP_400_BAD_REQUEST
            )
        
        log_file.status = 'UPLOADED'
        log_file.error_message = ''
        log_file.save()
        
        process_log_file.delay(str(log_file.id))
        
        return Response({'message': 'Reprocessing started', 'status': 'PROCESSING'})


class ConnectionRecordViewSet(viewsets.ReadOnlyModelViewSet):
    """ViewSet for viewing connection records"""
    queryset = ConnectionRecord.objects.all()
    serializer_class = ConnectionRecordSerializer
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['proto', 'service', 'conn_state', 'log_file']
    
    def get_queryset(self):
        queryset = super().get_queryset()
        
        # Filter by time range
        start_time = self.request.query_params.get('start_time')
        end_time = self.request.query_params.get('end_time')
        
        if start_time:
            queryset = queryset.filter(ts__gte=start_time)
        if end_time:
            queryset = queryset.filter(ts__lte=end_time)
        
        return queryset.order_by('-ts')


class SessionViewSet(viewsets.ReadOnlyModelViewSet):
    """
    ViewSet for viewing sessions
    
    Implements FR-07: Structured storage suitable for ML training/testing
    """
    queryset = Session.objects.all()
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['label', 'ap_id']
    
    def get_serializer_class(self):
        if self.action == 'retrieve':
            return SessionDetailSerializer
        return SessionListSerializer
    
    def get_queryset(self):
        queryset = super().get_queryset()
        
        # Filter by risk score
        min_risk = self.request.query_params.get('min_risk')
        max_risk = self.request.query_params.get('max_risk')
        
        if min_risk:
            queryset = queryset.filter(risk_score__gte=float(min_risk))
        if max_risk:
            queryset = queryset.filter(risk_score__lte=float(max_risk))
        
        # Filter by time
        start_date = self.request.query_params.get('start_date')
        end_date = self.request.query_params.get('end_date')
        
        if start_date:
            queryset = queryset.filter(start_time__gte=start_date)
        if end_date:
            queryset = queryset.filter(end_time__lte=end_date)
        
        return queryset.select_related('features').order_by('-start_time')
    
    @action(detail=True, methods=['get'])
    def connections(self, request, pk=None):
        """Get all connections for a session"""
        session = self.get_object()
        connections = session.connections.all()
        serializer = ConnectionRecordSerializer(connections, many=True)
        return Response(serializer.data)
    
    @action(detail=True, methods=['get'])
    def features(self, request, pk=None):
        """Get features for a session"""
        session = self.get_object()
        try:
            features = session.features
            serializer = SessionFeaturesSerializer(features)
            return Response(serializer.data)
        except SessionFeatures.DoesNotExist:
            return Response(
                {'error': 'Features not yet extracted'},
                status=status.HTTP_404_NOT_FOUND
            )
    
    @action(detail=True, methods=['post'])
    def label(self, request, pk=None):
        """
        Set label for a session (FR-09: Label from available evidence)
        """
        session = self.get_object()
        
        label = request.data.get('label')
        label_source = request.data.get('label_source', 'manual')
        confidence = request.data.get('confidence', 1.0)
        
        if not label:
            return Response(
                {'error': 'label is required'},
                status=status.HTTP_400_BAD_REQUEST
            )
        
        session.label = label
        session.label_source = label_source
        session.label_confidence = confidence
        session.save()
        
        # Audit log
        AuditLog.objects.create(
            user=request.user,
            action_type='USER_ACTION',
            description=f"Session {session.session_id} labeled as {label}",
            request_data={
                'session_id': session.session_id,
                'label': label,
                'label_source': label_source,
            }
        )
        
        return Response({
            'message': 'Label updated',
            'session_id': session.session_id,
            'label': label
        })


class FlowFeaturesViewSet(viewsets.ReadOnlyModelViewSet):
    """ViewSet for viewing flow features"""
    queryset = FlowFeatures.objects.all()
    serializer_class = FlowFeaturesSerializer
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['protocol', 'service', 'alert_flag', 'session']
    
    def get_queryset(self):
        queryset = super().get_queryset()
        
        # Filter by anomaly score
        min_score = self.request.query_params.get('min_anomaly_score')
        if min_score:
            queryset = queryset.filter(anomaly_score__gte=float(min_score))
        
        return queryset.order_by('-created_at')


class AlertViewSet(viewsets.ModelViewSet):
    """
    ViewSet for managing alerts
    
    Implements:
    - FR-16: Dashboard/web panel showing anomaly alerts
    - FR-17: Alert filtering by time, severity, AP, session
    """
    queryset = Alert.objects.all()
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['severity', 'status', 'assigned_to']
    
    def get_serializer_class(self):
        if self.action in ['update', 'partial_update']:
            return AlertUpdateSerializer
        elif self.action == 'retrieve':
            return AlertDetailSerializer
        return AlertListSerializer
    
    def get_queryset(self):
        queryset = super().get_queryset()
        
        # Time filter
        start_date = self.request.query_params.get('start_date')
        end_date = self.request.query_params.get('end_date')
        
        if start_date:
            queryset = queryset.filter(created_at__gte=start_date)
        if end_date:
            queryset = queryset.filter(created_at__lte=end_date)
        
        # Risk score filter
        min_risk = self.request.query_params.get('min_risk')
        if min_risk:
            queryset = queryset.filter(risk_score__gte=float(min_risk))
        
        # AP filter
        ap_id = self.request.query_params.get('ap_id')
        if ap_id:
            queryset = queryset.filter(session__ap_id=ap_id)
        
        # Device filter
        device_hash = self.request.query_params.get('device_hash')
        if device_hash:
            queryset = queryset.filter(session__device_hash=device_hash)
        
        return queryset.select_related('session', 'assigned_to').order_by('-created_at')
    
    def perform_update(self, serializer):
        """Track alert updates with history"""
        alert = self.get_object()
        old_status = alert.status
        
        instance = serializer.save()
        
        # Use AlertManager to track the change
        if old_status != instance.status:
            from apps.detection.alert_manager import AlertManager
            manager = AlertManager()
            # History is created in update_alert_status, but since we used serializer.save()
            # we create history manually here
            from apps.detection.models import AlertHistory
            AlertHistory.objects.create(
                alert=instance,
                user=self.request.user,
                action='STATUS_CHANGED',
                old_value={'status': old_status},
                new_value={'status': instance.status},
            )
    
    @action(detail=True, methods=['post'])
    def acknowledge(self, request, pk=None):
        """Quick acknowledge action"""
        alert = self.get_object()
        manager = AlertManager()
        manager.update_alert_status(
            alert, 'ACKNOWLEDGED',
            user=request.user,
            comment=request.data.get('comment', 'Acknowledged via API')
        )
        return Response({'message': 'Alert acknowledged', 'status': 'ACKNOWLEDGED'})
    
    @action(detail=True, methods=['post'])
    def resolve(self, request, pk=None):
        """Quick resolve action"""
        alert = self.get_object()
        
        resolution_notes = request.data.get('resolution_notes', '')
        is_false_positive = request.data.get('false_positive', False)
        
        new_status = 'FALSE_POSITIVE' if is_false_positive else 'RESOLVED'
        
        alert.resolution_notes = resolution_notes
        alert.save()
        
        manager = AlertManager()
        manager.update_alert_status(
            alert, new_status,
            user=request.user,
            comment=resolution_notes
        )
        return Response({'message': 'Alert resolved', 'status': new_status})
    
    @action(detail=False, methods=['get'])
    def statistics(self, request):
        """Get alert statistics"""
        manager = AlertManager()
        stats = manager.get_alert_statistics()
        return Response(stats)


class MLModelViewSet(viewsets.ReadOnlyModelViewSet):
    """ViewSet for viewing ML models"""
    queryset = MLModel.objects.all()
    serializer_class = MLModelSerializer
    permission_classes = [IsAuthenticated]
    
    @action(detail=True, methods=['post'])
    def set_default(self, request, pk=None):
        """Set a model as the default for inference"""
        if not request.user.is_staff:
            return Response(
                {'error': 'Admin permission required'},
                status=status.HTTP_403_FORBIDDEN
            )
        
        model = self.get_object()
        model.is_default = True
        model.save()
        
        return Response({'message': f'Model {model.name} v{model.version} set as default'})


class DashboardView(APIView):
    """
    Dashboard statistics endpoint
    
    Implements FR-16: Dashboard/web panel with key indicators
    """
    permission_classes = [IsAuthenticated]
    
    def get(self, request):
        now = timezone.now()
        today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        week_ago = now - timedelta(days=7)
        
        # Session stats
        total_sessions = Session.objects.count()
        sessions_today = Session.objects.filter(start_time__gte=today_start).count()
        
        # Flow stats
        total_flows = FlowFeatures.objects.count()
        
        # Alert stats
        total_alerts = Alert.objects.count()
        open_alerts = Alert.objects.filter(
            status__in=['NEW', 'ACKNOWLEDGED', 'INVESTIGATING']
        ).count()
        critical_alerts = Alert.objects.filter(
            severity='CRITICAL',
            status__in=['NEW', 'ACKNOWLEDGED', 'INVESTIGATING']
        ).count()
        high_alerts = Alert.objects.filter(
            severity='HIGH',
            status__in=['NEW', 'ACKNOWLEDGED', 'INVESTIGATING']
        ).count()
        alerts_today = Alert.objects.filter(created_at__gte=today_start).count()
        
        # Risk stats
        avg_risk = Session.objects.filter(
            risk_score__isnull=False
        ).aggregate(avg=Avg('risk_score'))['avg'] or 0
        
        # Model stats
        default_model = MLModel.objects.filter(is_default=True, status='ACTIVE').first()
        model_accuracy = default_model.accuracy if default_model else 0
        
        # Recent alerts
        recent_alerts = Alert.objects.order_by('-created_at')[:10]
        
        # Alert trend (last 7 days)
        from django.db.models.functions import TruncDate
        alert_trend = (
            Alert.objects
            .filter(created_at__gte=week_ago)
            .annotate(date=TruncDate('created_at'))
            .values('date')
            .annotate(count=Count('id'))
            .order_by('date')
        )
        
        # Sessions by risk level
        risk_distribution = {
            'low': Session.objects.filter(risk_score__lt=0.3).count(),
            'medium': Session.objects.filter(risk_score__gte=0.3, risk_score__lt=0.6).count(),
            'high': Session.objects.filter(risk_score__gte=0.6, risk_score__lt=0.8).count(),
            'critical': Session.objects.filter(risk_score__gte=0.8).count(),
        }
        
        # Top access points by alert count
        top_aps = (
            Alert.objects
            .filter(session__isnull=False)
            .values('session__ap_id')
            .annotate(alert_count=Count('id'))
            .order_by('-alert_count')[:5]
        )
        
        return Response({
            'summary': {
                'total_sessions': total_sessions,
                'total_flows': total_flows,
                'total_alerts': total_alerts,
                'open_alerts': open_alerts,
                'critical_alerts': critical_alerts,
                'high_alerts': high_alerts,
                'sessions_today': sessions_today,
                'alerts_today': alerts_today,
                'average_risk_score': round(avg_risk, 4),
                'model_accuracy': model_accuracy,
            },
            'recent_alerts': AlertListSerializer(recent_alerts, many=True).data,
            'alert_trend': list(alert_trend),
            'risk_distribution': risk_distribution,
            'top_access_points': list(top_aps),
            'active_model': {
                'name': default_model.name if default_model else None,
                'version': default_model.version if default_model else None,
                'accuracy': default_model.accuracy if default_model else None,
            }
        })


class DataExportView(APIView):
    """
    Data export endpoint
    
    Implements FR-08: Export session and flow datasets (CSV)
    """
    permission_classes = [IsAuthenticated]
    
    def post(self, request):
        serializer = DataExportSerializer(data=request.data)
        
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
        
        export_type = serializer.validated_data['export_type']
        export_format = serializer.validated_data['format']
        start_date = serializer.validated_data.get('start_date')
        end_date = serializer.validated_data.get('end_date')
        include_features = serializer.validated_data['include_features']
        
        # Build queryset based on export type
        if export_type == 'sessions':
            data = self._export_sessions(start_date, end_date, include_features)
        elif export_type == 'flows':
            data = self._export_flows(start_date, end_date)
        else:  # alerts
            data = self._export_alerts(start_date, end_date)
        
        # Format output
        if export_format == 'csv':
            return self._to_csv_response(data, f'{export_type}_export.csv')
        else:
            return Response(data)
    
    def _export_sessions(self, start_date, end_date, include_features):
        queryset = Session.objects.all()
        
        if start_date:
            queryset = queryset.filter(start_time__gte=start_date)
        if end_date:
            queryset = queryset.filter(end_time__lte=end_date)
        
        if include_features:
            queryset = queryset.select_related('features')
        
        data = []
        for session in queryset:
            row = {
                'session_id': session.session_id,
                'device_hash': session.device_hash,
                'ap_id': session.ap_id,
                'start_time': session.start_time.isoformat(),
                'end_time': session.end_time.isoformat() if session.end_time else None,
                'duration': session.duration,
                'bytes_up': session.bytes_up,
                'bytes_down': session.bytes_down,
                'packets_up': session.packets_up,
                'packets_down': session.packets_down,
                'risk_score': session.risk_score,
                'label': session.label,
            }
            
            if include_features and hasattr(session, 'features'):
                f = session.features
                row.update({
                    'unique_dest_ips': f.unique_dest_ips,
                    'unique_dest_ports': f.unique_dest_ports,
                    'tcp_count': f.tcp_count,
                    'udp_count': f.udp_count,
                    'successful_connections': f.successful_connections,
                    'failed_connections': f.failed_connections,
                    'avg_packet_size': f.avg_packet_size,
                    'connection_rate': f.connection_rate,
                })
            
            data.append(row)
        
        return data
    
    def _export_flows(self, start_date, end_date):
        queryset = FlowFeatures.objects.all()
        
        if start_date:
            queryset = queryset.filter(created_at__gte=start_date)
        if end_date:
            queryset = queryset.filter(created_at__lte=end_date)
        
        return list(queryset.values(
            'flow_id', 'protocol', 'service', 'bytes', 'packets',
            'direction', 'duration', 'state', 'anomaly_score', 'alert_flag'
        ))
    
    def _export_alerts(self, start_date, end_date):
        queryset = Alert.objects.all()
        
        if start_date:
            queryset = queryset.filter(created_at__gte=start_date)
        if end_date:
            queryset = queryset.filter(created_at__lte=end_date)
        
        return list(queryset.values(
            'alert_id', 'title', 'severity', 'status', 'risk_score',
            'created_at', 'acknowledged_at', 'resolved_at'
        ))
    
    def _to_csv_response(self, data, filename):
        import csv
        import io
        
        if not data:
            return Response({'error': 'No data to export'}, status=status.HTTP_404_NOT_FOUND)
        
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=data[0].keys())
        writer.writeheader()
        writer.writerows(data)
        
        response = HttpResponse(output.getvalue(), content_type='text/csv')
        response['Content-Disposition'] = f'attachment; filename="{filename}"'
        return response