import logging
import csv
import io
from datetime import timedelta
from django.conf import settings

from django.http import HttpResponse
from django.utils import timezone
from django.db.models import Avg, Count, Sum

from rest_framework import viewsets, status
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.permissions import IsAuthenticated
from django_filters.rest_framework import DjangoFilterBackend

from apps.core.models import AuditLog
from apps.core.utils import get_client_ip
from apps.accounts.permissions import CanExport
from .models import Session, SessionFeatures, FlowFeatures
from .serializers import (
    SessionListSerializer, SessionDetailSerializer, SessionLabelSerializer,
    SessionFeaturesSerializer, FlowFeaturesSerializer, FlowFeaturesDetailSerializer,
    DataExportSerializer
)
from apps.detection.models import Alert

logger = logging.getLogger(__name__)


class SessionViewSet(viewsets.ReadOnlyModelViewSet):
    """
    ViewSet for viewing sessions
    Implements FR-07: Structured storage for ML training/testing
    """
    queryset = Session.objects.all()
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['label', 'ap__ap_id', 'device_hash', 'device_mac_hash']

    def get_serializer_class(self):
        if self.action == 'retrieve':
            return SessionDetailSerializer
        return SessionListSerializer

    def get_queryset(self):
        queryset = super().get_queryset()

        # Risk score filter
        min_risk = self.request.query_params.get('min_risk')
        max_risk = self.request.query_params.get('max_risk')
        if min_risk:
            queryset = queryset.filter(risk_score__gte=float(min_risk))
        if max_risk:
            queryset = queryset.filter(risk_score__lte=float(max_risk))

        # Time filter
        start_date = self.request.query_params.get('start_date')
        end_date = self.request.query_params.get('end_date')
        if start_date:
            queryset = queryset.filter(start_time__gte=start_date)
        if end_date:
            queryset = queryset.filter(end_time__lte=end_date)

        # MAC address filter
        mac_hash = self.request.query_params.get('mac_hash')
        if mac_hash:
            queryset = queryset.filter(device_mac_hash=mac_hash)

        # Filter sessions with MAC only
        has_mac = self.request.query_params.get('has_mac')
        if has_mac and has_mac.lower() == 'true':
            queryset = queryset.exclude(device_mac_hash='')

        # Only anomalies
        anomalies_only = self.request.query_params.get('anomalies_only')
        if anomalies_only and anomalies_only.lower() == 'true':
            threshold = float(self.request.query_params.get('threshold', 0.7))
            queryset = queryset.filter(risk_score__gte=threshold)

        return queryset.select_related('features', 'ap', 'data_source').order_by('-start_time')

    # ... (keep all existing actions: connections, features, label, risk_details, by_mac, mac_correlation, statistics)

    # Only showing the statistics endpoint update to include new fields
    @action(detail=False, methods=['get'])
    def statistics(self, request):
        """Get session statistics (updated with data_source and label_source)"""
        queryset = self.get_queryset()

        total = queryset.count()
        by_label = dict(
            queryset.values('label').annotate(count=Count('id')).values_list('label', 'count')
        )
        by_label_source = dict(
            queryset.values('label_source').annotate(count=Count('id')).values_list('label_source', 'count')
        )
        avg_risk = queryset.filter(risk_score__isnull=False).aggregate(avg=Avg('risk_score'))['avg']
        total_bytes = queryset.aggregate(
            total=Sum('bytes_up') + Sum('bytes_down')
        )['total'] or 0

        # By AP (using the FK)
        by_ap = list(
            queryset.values('ap__ap_id', 'ap__ap_name').annotate(
                count=Count('id'),
                avg_risk=Avg('risk_score')
            ).order_by('-count')[:10]
        )

        # By Data Source
        by_data_source = list(
            queryset.values('data_source__name').annotate(
                count=Count('id'),
                avg_risk=Avg('risk_score')
            ).order_by('-count')
        )

        sessions_with_mac = queryset.exclude(device_mac_hash='').count()
        unique_macs = queryset.exclude(device_mac_hash='').values('device_mac_hash').distinct().count()

        return Response({
            'total_sessions': total,
            'by_label': by_label,
            'by_label_source': by_label_source,
            'average_risk_score': round(avg_risk, 4) if avg_risk else None,
            'total_bytes_transferred': total_bytes,
            'top_access_points': by_ap,
            'by_data_source': by_data_source,
            'mac_statistics': {
                'sessions_with_mac': sessions_with_mac,
                'sessions_without_mac': total - sessions_with_mac,
                'mac_coverage_percentage': round((sessions_with_mac / total * 100) if total > 0 else 0, 2),
                'unique_mac_addresses': unique_macs,
            }
        })


class FlowFeaturesViewSet(viewsets.ReadOnlyModelViewSet):
    """ViewSet for viewing flow features"""
    queryset = FlowFeatures.objects.all()
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['protocol', 'service', 'alert_flag', 'session']
    
    def get_serializer_class(self):
        if self.action == 'retrieve':
            return FlowFeaturesDetailSerializer
        return FlowFeaturesSerializer
    
    def get_queryset(self):
        queryset = super().get_queryset()
        min_score = self.request.query_params.get('min_anomaly_score')
        if min_score:
            queryset = queryset.filter(anomaly_score__gte=float(min_score))
        flagged_only = self.request.query_params.get('flagged_only')
        if flagged_only and flagged_only.lower() == 'true':
            queryset = queryset.filter(alert_flag=True)
        return queryset.select_related('session', 'session__ap', 'session__data_source').order_by('-created_at')


EXPORT_JSON_LIMIT = getattr(settings, 'EXPORT_JSON_LIMIT', 100000)

class DataExportView(APIView):
    """
    Data export endpoint with role‑based profiles and user‑friendly columns.
    Implements FR-08, FR-18, AC-8, and client's reporting improvements.
    """
    permission_classes = [IsAuthenticated, CanExport]

    EXPORT_SCHEMA_VERSION = 'v2.0.0'

    def post(self, request):
        serializer = DataExportSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        validated = serializer.validated_data
        export_type = validated['export_type']          # sessions, flows, features, alerts
        export_format = validated['format']             # csv, json
        start_date = validated.get('start_date')
        end_date = validated.get('end_date')
        profile = validated.get('profile', 'analyst')
        include_derived = validated.get('include_derived', True)

        # Build generator based on export type and profile
        if export_type == 'sessions':
            data_generator = self._export_sessions(start_date, end_date, profile, include_derived)
        elif export_type == 'flows':
            data_generator = self._export_flows(start_date, end_date, profile)
        elif export_type == 'features':
            data_generator = self._export_features(start_date, end_date, profile)
        else:  # alerts
            data_generator = self._export_alerts(start_date, end_date, profile, include_derived)

        # For CSV, stream directly
        if export_format == 'csv':
            return self._stream_csv_response(data_generator, export_type, profile, start_date, end_date, request.user)

        # For JSON, collect all rows (but limit to avoid memory issues)
        rows = []
        for i, row in enumerate(data_generator):
            if i >= EXPORT_JSON_LIMIT:
                logger.warning(f"JSON export truncated at {EXPORT_JSON_LIMIT} records. Use CSV for full export.")
                break
            rows.append(row)

        metadata = {
            'export_schema_version': self.EXPORT_SCHEMA_VERSION,
            'generated_at': timezone.now().isoformat(),
            'generated_by': request.user.username,
            'export_type': export_type,
            'profile': profile,
            'record_count': len(rows),
            'date_range': f"{start_date or 'all'} to {end_date or 'all'}",
            'truncated': len(rows) >= EXPORT_JSON_LIMIT,
        }

        AuditLog.objects.create(
            user=request.user,
            action_type=AuditLog.ActionTypes.USER_ACTION,
            description=f"Data export: {export_type} (JSON) with profile={profile}, records={len(rows)}",
            ip_address=get_client_ip(request),
            request_data={'export_type': export_type, 'format': 'json', 'profile': profile}
        )

        return Response({
            'success': True,
            'metadata': metadata,
            'record_count': len(rows),
            'data': rows
        })

    # ----------------------------------------------------------------------
    # Session Export (generator)
    # ----------------------------------------------------------------------
    def _export_sessions(self, start_date, end_date, profile, include_derived):
        queryset = Session.objects.all().select_related('ap', 'data_source', 'features')
        if start_date:
            queryset = queryset.filter(start_time__gte=start_date)
        if end_date:
            queryset = queryset.filter(end_time__lte=end_date)

        # No limit – iterate efficiently
        for session in queryset.iterator(chunk_size=500):
            yield self._build_session_row(session, profile, include_derived)

    def _build_session_row(self, session, profile, include_derived):
        """Build a user‑friendly session row based on export profile."""
        row = {
            'session_id': session.session_id,
            'device_identifier_hash': session.device_hash,
            'device_mac_hash': session.device_mac_hash or '',
            'access_point_id': session.ap.ap_id if session.ap else (session.ap_identifier or ''),
            'access_point_name': session.ap.ap_name if session.ap else '',
            'data_source': session.data_source.name if session.data_source else '',
            'dataset_origin': session.dataset_source or '',
            'session_start': session.start_time.isoformat(),
            'session_end': session.end_time.isoformat() if session.end_time else '',
            'duration_seconds': round(session.duration, 2) if session.duration else 0,
            'bytes_uploaded': session.bytes_up,
            'bytes_downloaded': session.bytes_down,
            'packets_uploaded': session.packets_up,
            'packets_downloaded': session.packets_down,
            'total_bytes': session.bytes_up + session.bytes_down,
            'total_packets': session.packets_up + session.packets_down,
            'connection_count': session.connection_count,
            'reauth_count': session.reauth_count,
            'failed_authentication_attempts': session.failed_attempts,
            'risk_score': round(session.risk_score, 4) if session.risk_score else None,
            'label': session.label,
            'label_source': session.label_source or '',
        }

        if include_derived:
            row.update(self._derive_session_categories(session))

        if profile == 'researcher' and hasattr(session, 'features') and session.features:
            f = session.features
            row.update({
                'unique_dest_ips': f.unique_dest_ips,
                'unique_dest_ports': f.unique_dest_ports,
                'tcp_count': f.tcp_count,
                'udp_count': f.udp_count,
                'icmp_count': f.icmp_count,
                'tcp_ratio': round(f.tcp_ratio, 4),
                'udp_ratio': round(f.udp_ratio, 4),
                'http_count': f.http_count,
                'https_count': f.https_count,
                'dns_count': f.dns_count,
                'ssh_count': f.ssh_count,
                'successful_connections': f.successful_connections,
                'failed_connections': f.failed_connections,
                'rejected_connections': f.rejected_connections,
                'success_ratio': round(f.success_ratio, 4),
                'avg_packet_size': round(f.avg_packet_size, 2),
                'std_packet_size': round(f.std_packet_size, 2),
                'avg_connection_duration': round(f.avg_connection_duration, 2),
                'connection_rate': round(f.connection_rate, 4),
                'port_diversity_score': round(f.port_diversity_score, 4),
                'uses_well_known_ports': f.uses_well_known_ports,
                'uses_high_ports': f.uses_high_ports,
            })
        elif profile == 'admin':
            row['metadata'] = session.metadata
            row['created_at'] = session.created_at.isoformat()
            row['updated_at'] = session.updated_at.isoformat()
            row['labeled_by'] = session.labeled_by.username if session.labeled_by else ''
            row['labeled_at'] = session.labeled_at.isoformat() if session.labeled_at else ''
            row['label_confidence'] = session.label_confidence

        return row

    def _derive_session_categories(self, session):
        """Add business‑friendly categories."""
        categories = {}
        risk = session.risk_score
        if risk is None:
            categories['risk_category'] = 'Unscored'
        elif risk >= 0.95:
            categories['risk_category'] = 'Critical'
        elif risk >= 0.8:
            categories['risk_category'] = 'High'
        elif risk >= 0.6:
            categories['risk_category'] = 'Medium'
        else:
            categories['risk_category'] = 'Low'

        if session.label in ['anomaly', 'attack']:
            categories['status_category'] = 'Unresolved' if (session.risk_score and session.risk_score >= 0.8) else 'Reviewed'
        elif session.label == 'suspicious':
            categories['status_category'] = 'Under Review'
        elif session.label == 'normal':
            categories['status_category'] = 'Resolved'
        else:
            categories['status_category'] = 'Unknown'

        total_bytes = session.bytes_up + session.bytes_down
        if total_bytes > 100_000_000:
            categories['traffic_category'] = 'Heavy'
        elif total_bytes > 10_000_000:
            categories['traffic_category'] = 'Moderate'
        else:
            categories['traffic_category'] = 'Light'

        hour = session.start_time.hour
        day = session.start_time.weekday()
        if day >= 5:
            categories['time_category'] = 'Weekend'
        elif 9 <= hour <= 17:
            categories['time_category'] = 'Business Hours'
        else:
            categories['time_category'] = 'Off-hours'

        return categories

    # ----------------------------------------------------------------------
    # Flow Export (generator)
    # ----------------------------------------------------------------------
    def _export_flows(self, start_date, end_date, profile):
        queryset = FlowFeatures.objects.select_related('session', 'session__ap', 'session__data_source')
        if start_date:
            queryset = queryset.filter(created_at__gte=start_date)
        if end_date:
            queryset = queryset.filter(created_at__lte=end_date)

        for flow in queryset.iterator(chunk_size=500):
            row = {
                'flow_id': flow.flow_id,
                'session_id': flow.session.session_id if flow.session else '',
                'protocol': flow.protocol,
                'service': flow.service or '',
                'source_port': flow.src_port,
                'destination_port': flow.dst_port,
                'bytes_total': flow.bytes_total,
                'packets_total': flow.packets_total,
                'direction': flow.direction,
                'duration_seconds': round(flow.duration, 3) if flow.duration else 0,
                'inter_arrival_time_mean_seconds': round(flow.inter_arrival_time_mean, 6) if flow.inter_arrival_time_mean else '',
                'connection_state': flow.state,
                'is_established': flow.is_established,
                'is_rejected': flow.is_rejected,
                'anomaly_score': round(flow.anomaly_score, 4) if flow.anomaly_score else '',
                'alert_flagged': flow.alert_flag,
                'upload_ratio': round(flow.upload_ratio, 4) if flow.upload_ratio else '',
            }
            if profile == 'researcher':
                row['feature_vector'] = flow.feature_vector
            yield row

    # ----------------------------------------------------------------------
    # Features Export (generator)
    # ----------------------------------------------------------------------
    def _export_features(self, start_date, end_date, profile):
        queryset = SessionFeatures.objects.select_related('session')
        if start_date:
            queryset = queryset.filter(created_at__gte=start_date)
        if end_date:
            queryset = queryset.filter(created_at__lte=end_date)

        for sf in queryset.iterator(chunk_size=500):
            row = {
                'session_id': sf.session.session_id,
                'extractor_version': sf.extractor_version,
                'feature_names': sf.feature_names,
                'feature_vector': sf.feature_vector,
                'label': sf.session.label,
                'label_source': sf.session.label_source,
                'risk_score': sf.session.risk_score,
                'duration_seconds': sf.duration_seconds,
                'total_bytes': sf.total_bytes,
                'total_packets': sf.total_packets,
                'bytes_per_second': sf.bytes_per_second,
                'upload_download_ratio': sf.upload_download_ratio,
                'unique_dest_ips': sf.unique_dest_ips,
                'unique_dest_ports': sf.unique_dest_ports,
                'success_ratio': sf.success_ratio,
                'avg_packet_size': sf.avg_packet_size,
                'connection_rate': sf.connection_rate,
            }
            if profile == 'admin':
                row['created_at'] = sf.created_at.isoformat()
                row['session_metadata'] = sf.session.metadata
            yield row

    # ----------------------------------------------------------------------
    # Alert Export (generator)
    # ----------------------------------------------------------------------
    def _export_alerts(self, start_date, end_date, profile, include_derived):
        queryset = Alert.objects.select_related('session', 'detection_result', 'detection_result__model', 'data_source')
        if start_date:
            queryset = queryset.filter(created_at__gte=start_date)
        if end_date:
            queryset = queryset.filter(created_at__lte=end_date)

        for alert in queryset.iterator(chunk_size=500):
            row = {
                'alert_id': alert.alert_id,
                'title': alert.title,
                'description': alert.description,
                'severity': alert.severity,
                'risk_score': round(alert.risk_score, 4),
                'status': alert.status,
                'created_at': alert.created_at.isoformat(),
                'acknowledged_at': alert.acknowledged_at.isoformat() if alert.acknowledged_at else '',
                'resolved_at': alert.resolved_at.isoformat() if alert.resolved_at else '',
                'session_id': alert.session.session_id if alert.session else '',
                'model_version': alert.model_version,
                'data_source': alert.data_source.name if alert.data_source else '',
                'preprocessing_version': alert.preprocessing_version,
                'feature_set_version': alert.feature_set_version,
                'threshold_version': alert.threshold_version,
                'indicator_summary': alert.indicator_summary,
                'affected_assets': alert.affected_assets,
            }
            if include_derived:
                row['response_time_hours'] = round((alert.resolved_at - alert.created_at).total_seconds() / 3600, 1) if alert.resolved_at else ''
                if alert.status == 'FALSE_POSITIVE':
                    row['classification'] = 'False Positive'
                elif alert.severity in ['CRITICAL', 'HIGH'] and alert.status not in ['RESOLVED', 'CLOSED']:
                    row['classification'] = 'Unresolved Threat'
                else:
                    row['classification'] = 'Resolved'
            if profile == 'admin':
                row['assigned_to'] = alert.assigned_to.username if alert.assigned_to else ''
                row['investigation_notes'] = alert.investigation_notes
                row['resolution_notes'] = alert.resolution_notes
            yield row

    # ----------------------------------------------------------------------
    # Streaming CSV Response
    # ----------------------------------------------------------------------
    def _stream_csv_response(self, data_generator, export_type, profile, start_date, end_date, user):
        """
        Stream CSV rows as they are generated, without loading everything into memory.
        """
        import csv
        from django.http import StreamingHttpResponse

        class Echo:
            """An object that implements write() for streaming CSV."""
            def write(self, value):
                return value

        # Get first row to determine fieldnames
        first_row = None
        for first_row in data_generator:
            break
        if not first_row:
            return Response({'error': 'No data to export'}, status=404)

        # Reconstruct generator (since we consumed one item)
        def row_generator():
            yield first_row
            for row in data_generator:
                yield row

        # Generate CSV header and rows
        def csv_stream():
            buffer = io.StringIO()
            writer = csv.DictWriter(buffer, fieldnames=first_row.keys())
            # Write metadata comments
            yield f'# Export Metadata\n'
            yield f'# export_schema_version: {self.EXPORT_SCHEMA_VERSION}\n'
            yield f'# generated_at: {timezone.now().isoformat()}\n'
            yield f'# generated_by: {user.username}\n'
            yield f'# export_type: {export_type}\n'
            yield f'# profile: {profile}\n'
            yield f'# date_range: {start_date or "all"} to {end_date or "all"}\n'
            yield '\n'
            # Write header
            writer.writeheader()
            yield buffer.getvalue()
            buffer.truncate(0)
            buffer.seek(0)
            # Write rows
            for row in row_generator():
                writer.writerow(row)
                yield buffer.getvalue()
                buffer.truncate(0)
                buffer.seek(0)

        response = StreamingHttpResponse(csv_stream(), content_type='text/csv')
        response['Content-Disposition'] = f'attachment; filename="{export_type}_{profile}_export.csv"'
        return response