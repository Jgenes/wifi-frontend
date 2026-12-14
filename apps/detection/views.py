import csv
import io
import json
import logging
from django.http import HttpResponse

from .report_generator import EnhancedNetworkReportGenerator, NetworkReportGenerator
from .serializers import EnhancedNetworkReportSerializer
from django.utils import timezone
from django.core.cache import cache
from django.db.models import Count, Avg, Q

from rest_framework import viewsets, status
from rest_framework.decorators import action
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated, IsAdminUser
from django_filters.rest_framework import DjangoFilterBackend

from apps.core.models import AuditLog
from apps.core.utils import get_client_ip
from .models import MLModel, DetectionResult, Alert, ThreatIntelligence, AlertHistory
from .serializers import (
    MLModelSerializer, MLModelCreateSerializer,
    DetectionResultSerializer, DetectionResultDetailSerializer,
    AlertListSerializer, AlertDetailSerializer, AlertUpdateSerializer, AlertAssignSerializer,
    ThreatIntelligenceSerializer, ThreatIntelligenceCreateSerializer, AlertHistorySerializer,
    NetworkReportSerializer, DetectionStatsSerializer
)
from .alert_manager import AlertManager

logger = logging.getLogger(__name__)


class MLModelViewSet(viewsets.ModelViewSet):
    """ViewSet for ML models"""
    queryset = MLModel.objects.all()
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['model_type', 'status', 'is_default']
    
    def get_serializer_class(self):
        if self.action == 'create':
            return MLModelCreateSerializer
        return MLModelSerializer
    
    def get_permissions(self):
        if self.action in ['create', 'update', 'partial_update', 'destroy']:
            return [IsAuthenticated(), IsAdminUser()]
        return [IsAuthenticated()]
    
    @action(detail=True, methods=['post'])
    def set_default(self, request, pk=None):
        """Set model as default"""
        model = self.get_object()
        
        if model.status != 'ACTIVE':
            return Response(
                {'error': 'Only active models can be set as default'},
                status=status.HTTP_400_BAD_REQUEST
            )
        
        model.is_default = True
        model.save()
        
        return Response({
            'success': True,
            'message': f'Model {model.name} v{model.version} set as default'
        })
    
    @action(detail=True, methods=['post'])
    def train(self, request, pk=None):
        """Trigger model training"""
        from apps.analysis.tasks import train_model
        
        model = self.get_object()
        
        if model.status == 'TRAINING':
            return Response(
                {'error': 'Model is already training'},
                status=status.HTTP_400_BAD_REQUEST
            )
        
        training_params = request.data.get('hyperparameters', {})
        
        train_model.delay(str(model.id), training_params)
        
        model.status = 'TRAINING'
        model.save()
        
        return Response({
            'success': True,
            'message': 'Training started',
            'model_id': str(model.id)
        })
    
    @action(detail=False, methods=['get'])
    def statistics(self, request):
        """Get model statistics"""
        total = MLModel.objects.count()
        active = MLModel.objects.filter(status='ACTIVE').count()
        default_model = MLModel.objects.filter(is_default=True).first()
        
        return Response({
            'total_models': total,
            'active_models': active,
            'default_model': MLModelSerializer(default_model).data if default_model else None
        })


class DetectionResultViewSet(viewsets.ReadOnlyModelViewSet):
    """ViewSet for detection results"""
    queryset = DetectionResult.objects.all()
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['prediction', 'model', 'batch_id']
    
    def get_serializer_class(self):
        if self.action == 'retrieve':
            return DetectionResultDetailSerializer
        return DetectionResultSerializer
    
    def get_queryset(self):
        queryset = super().get_queryset()
        
        # Filter by risk score
        min_risk = self.request.query_params.get('min_risk')
        max_risk = self.request.query_params.get('max_risk')
        
        if min_risk:
            queryset = queryset.filter(risk_score__gte=float(min_risk))
        if max_risk:
            queryset = queryset.filter(risk_score__lte=float(max_risk))
        
        # Filter by anomalies only
        anomalies_only = self.request.query_params.get('anomalies_only')
        if anomalies_only and anomalies_only.lower() == 'true':
            queryset = queryset.filter(prediction='anomaly')
        
        # Filter by date range
        start_date = self.request.query_params.get('start_date')
        end_date = self.request.query_params.get('end_date')
        
        if start_date:
            queryset = queryset.filter(created_at__gte=start_date)
        if end_date:
            queryset = queryset.filter(created_at__lte=end_date)
        
        return queryset.select_related('model', 'session').order_by('-created_at')
    
    @action(detail=False, methods=['get'])
    def stats(self, request):
        """
        Get detection statistics
        Implements the DetectionStats interface
        """
        queryset = self.get_queryset()
        
        # Calculate statistics
        total = queryset.count()
        anomalies = queryset.filter(prediction='anomaly').count()
        normal = total - anomalies
        
        # Average scores
        avg_stats = queryset.aggregate(
            avg_confidence=Avg('confidence'),
            avg_anomaly_score=Avg('anomaly_score')
        )
        
        # Model accuracy (from default model)
        default_model = MLModel.objects.filter(is_default=True).first()
        model_accuracy = default_model.accuracy if default_model else None
        
        # Recent detections
        recent = queryset[:10]
        
        stats_data = {
            'total_predictions': total,
            'anomalies_detected': anomalies,
            'normal_traffic': normal,
            'avg_confidence': round(avg_stats['avg_confidence'] or 0, 4),
            'avg_anomaly_score': round(avg_stats['avg_anomaly_score'] or 0, 4),
            'model_accuracy': model_accuracy,
            'recent_detections': DetectionResultSerializer(recent, many=True).data
        }
        
        serializer = DetectionStatsSerializer(stats_data)
        return Response(serializer.data)
    
    @action(detail=False, methods=['get'])
    def timeline(self, request):
        """Get detection timeline data"""
        from django.db.models.functions import TruncHour, TruncDay
        from datetime import timedelta
        from django.utils import timezone
        
        # Get time range
        hours = int(request.query_params.get('hours', 24))
        start_time = timezone.now() - timedelta(hours=hours)
        
        # Determine grouping
        if hours <= 24:
            trunc_func = TruncHour
            format_str = '%Y-%m-%d %H:00'
        else:
            trunc_func = TruncDay
            format_str = '%Y-%m-%d'
        
        # Aggregate by time
        timeline = DetectionResult.objects.filter(
            created_at__gte=start_time
        ).annotate(
            time_bucket=trunc_func('created_at')
        ).values('time_bucket').annotate(
            total=Count('id'),
            anomalies=Count('id', filter=Q(prediction='anomaly')),
            avg_risk=Avg('risk_score')
        ).order_by('time_bucket')
        
        return Response({
            'timeline': [
                {
                    'timestamp': item['time_bucket'].strftime(format_str),
                    'total': item['total'],
                    'anomalies': item['anomalies'],
                    'normal': item['total'] - item['anomalies'],
                    'avg_risk_score': round(item['avg_risk'] or 0, 3)
                }
                for item in timeline
            ]
        })
    
    @action(detail=False, methods=['get'])
    def distribution(self, request):
        """Get prediction distribution"""
        queryset = self.get_queryset()
        
        # By prediction type
        by_prediction = dict(
            queryset.values('prediction').annotate(
                count=Count('id')
            ).values_list('prediction', 'count')
        )
        
        # By risk score ranges
        risk_ranges = {
            'critical': queryset.filter(risk_score__gte=0.9).count(),
            'high': queryset.filter(risk_score__gte=0.7, risk_score__lt=0.9).count(),
            'medium': queryset.filter(risk_score__gte=0.5, risk_score__lt=0.7).count(),
            'low': queryset.filter(risk_score__lt=0.5).count(),
        }
        
        # By model
        by_model = list(
            queryset.values('model__name', 'model__version').annotate(
                count=Count('id'),
                avg_confidence=Avg('confidence')
            ).order_by('-count')[:5]
        )
        
        return Response({
            'by_prediction': by_prediction,
            'by_risk_level': risk_ranges,
            'by_model': by_model
        })


class AlertViewSet(viewsets.ModelViewSet):
    """
    ViewSet for managing alerts
    Implements FR-16, FR-17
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
        params = self.request.query_params

        # --- Severity (multi) ---
        severity_param = params.get('severity')
        if severity_param:
            severities = [s.strip().upper() for s in severity_param.split(',') if s.strip()]
            queryset = queryset.filter(severity__in=severities)

        # --- Status (multi) ---
        status_param = params.get('status')
        if status_param:
            statuses = [s.strip().upper() for s in status_param.split(',') if s.strip()]
            queryset = queryset.filter(status__in=statuses)

        # --- Date range: support both date_from/date_to and start_date/end_date ---
        date_from = params.get('date_from') or params.get('start_date')
        date_to = params.get('date_to') or params.get('end_date')

        if date_from:
            queryset = queryset.filter(created_at__gte=date_from)
        if date_to:
            queryset = queryset.filter(created_at__lte=date_to)

        # --- Risk score filters ---
        min_risk = params.get('min_risk')
        if min_risk:
            queryset = queryset.filter(risk_score__gte=float(min_risk))

        max_risk = params.get('max_risk')
        if max_risk:
            queryset = queryset.filter(risk_score__lte=float(max_risk))

        # --- AP filter (FR-17) ---
        ap_id = params.get('ap_id')
        if ap_id:
            queryset = queryset.filter(session__ap_id=ap_id)

        # --- Device filter (FR-17) ---
        device_hash = params.get('device_hash')
        if device_hash:
            queryset = queryset.filter(session__device_hash=device_hash)

        # --- Open alerts only ---
        open_only = params.get('open_only')
        if open_only and open_only.lower() == 'true':
            queryset = queryset.filter(status__in=['NEW', 'ACKNOWLEDGED', 'INVESTIGATING'])

        # --- Search ---
        search = params.get('search')
        if search:
            queryset = queryset.filter(
                Q(title__icontains=search) |
                Q(description__icontains=search) |
                Q(session__ap_identifier__icontains=search) |
                Q(session__device_hash__icontains=search) |
                Q(source_ip_hash__icontains=search) |
                Q(dest_ip_hash__icontains=search)
            )

        return queryset.select_related('session', 'assigned_to').order_by('-created_at')

    @action(detail=False, methods=['post'], url_path='action')
    def perform_action(self, request):
        """
        Generic action endpoint used by the frontend.
        Expected payload (example):
        {
          "id": "123",                # alert PK
          "action": "acknowledge" | "start_investigation" | "resolve" | "assign" | "add_note",
          "comment": "...",           # optional
          "resolution_notes": "...",  # for resolve
          "false_positive": false,    # for resolve
          "assigned_to": user_id,     # for assign
          "note": "..."               # for add_note
        }
        """
        data = request.data
        alert_id = data.get('id') or data.get('alert_id')
        if not alert_id:
            return Response({'error': 'id is required'}, status=status.HTTP_400_BAD_REQUEST)

        action_name = data.get('action')
        if not action_name:
            return Response({'error': 'action is required'}, status=status.HTTP_400_BAD_REQUEST)

        alert = Alert.objects.get(pk=alert_id)

        if action_name == 'acknowledge':
            comment = data.get('comment', 'Acknowledged via API')
            manager = AlertManager()
            manager.update_alert_status(alert, 'ACKNOWLEDGED', user=request.user, comment=comment)
            return Response({'success': True, 'status': 'ACKNOWLEDGED'})

        if action_name == 'start_investigation':
            comment = data.get('comment', 'Investigation started')
            manager = AlertManager()
            manager.update_alert_status(alert, 'INVESTIGATING', user=request.user, comment=comment)
            if not alert.assigned_to:
                alert.assigned_to = request.user
                alert.save(update_fields=['assigned_to'])
            return Response({'success': True, 'status': 'INVESTIGATING'})

        if action_name == 'resolve':
            resolution_notes = data.get('resolution_notes', '')
            is_false_positive = data.get('false_positive', False)
            new_status = 'FALSE_POSITIVE' if is_false_positive else 'RESOLVED'

            if resolution_notes:
                alert.resolution_notes = resolution_notes
                alert.save(update_fields=['resolution_notes'])

            manager = AlertManager()
            manager.update_alert_status(alert, new_status, user=request.user, comment=resolution_notes)
            return Response({'success': True, 'status': new_status})

        if action_name == 'assign':
            assignee_id = data.get('assigned_to')
            if not assignee_id:
                return Response({'error': 'assigned_to is required'}, status=status.HTTP_400_BAD_REQUEST)

            from django.contrib.auth import get_user_model
            User = get_user_model()
            assignee = User.objects.get(pk=assignee_id)

            comment = data.get('comment', '')

            manager = AlertManager()
            manager.assign_alert(alert, assignee, user=request.user, comment=comment)
            return Response({'success': True, 'assigned_to': assignee.username})

        if action_name == 'add_note':
            note = data.get('note')
            if not note:
                return Response({'error': 'note is required'}, status=status.HTTP_400_BAD_REQUEST)

            existing = alert.investigation_notes or ''
            timestamp = timezone.now().strftime('%Y-%m-%d %H:%M:%S')
            new_note = f"\n[{timestamp}] {request.user.username}: {note}"
            alert.investigation_notes = existing + new_note
            alert.save(update_fields=['investigation_notes'])

            from .models import AlertHistory
            AlertHistory.objects.create(
                alert=alert,
                user=request.user,
                action='NOTE_ADDED',
                new_value={'note': note}
            )
            return Response({'success': True})

        return Response({'error': f'Unknown action: {action_name}'}, status=status.HTTP_400_BAD_REQUEST)
    
    def perform_update(self, serializer):
        """Track alert updates with history"""
        alert = self.get_object()
        old_status = alert.status
        comment = serializer.validated_data.pop('comment', '')
        
        instance = serializer.save()
        
        # Create history if status changed
        if old_status != instance.status:
            from .models import AlertHistory
            AlertHistory.objects.create(
                alert=instance,
                user=self.request.user,
                action='STATUS_CHANGED',
                old_value={'status': old_status},
                new_value={'status': instance.status},
                comment=comment
            )
            
            # Update timestamps
            if instance.status == 'ACKNOWLEDGED':
                instance.acknowledged_at = timezone.now()
                instance.save(update_fields=['acknowledged_at'])
            elif instance.status in ['RESOLVED', 'CLOSED', 'FALSE_POSITIVE']:
                instance.resolved_at = timezone.now()
                instance.save(update_fields=['resolved_at'])
    
    @action(detail=True, methods=['post'])
    def acknowledge(self, request, pk=None):
        """Quick acknowledge action"""
        alert = self.get_object()
        comment = request.data.get('comment', 'Acknowledged via API')
        
        manager = AlertManager()
        manager.update_alert_status(alert, 'ACKNOWLEDGED', user=request.user, comment=comment)
        
        return Response({
            'success': True,
            'message': 'Alert acknowledged',
            'alert_id': alert.alert_id,
            'status': 'ACKNOWLEDGED'
        })
    
    @action(detail=True, methods=['post'])
    def start_investigation(self, request, pk=None):
        """Mark alert as being investigated"""
        alert = self.get_object()
        comment = request.data.get('comment', 'Investigation started')
        
        manager = AlertManager()
        manager.update_alert_status(alert, 'INVESTIGATING', user=request.user, comment=comment)
        
        # Auto-assign to current user if not assigned
        if not alert.assigned_to:
            alert.assigned_to = request.user
            alert.save(update_fields=['assigned_to'])
        
        return Response({
            'success': True,
            'message': 'Investigation started',
            'alert_id': alert.alert_id,
            'status': 'INVESTIGATING'
        })
    
    @action(detail=True, methods=['post'])
    def resolve(self, request, pk=None):
        """Resolve an alert"""
        alert = self.get_object()
        
        resolution_notes = request.data.get('resolution_notes', '')
        is_false_positive = request.data.get('false_positive', False)
        
        new_status = 'FALSE_POSITIVE' if is_false_positive else 'RESOLVED'
        
        if resolution_notes:
            alert.resolution_notes = resolution_notes
            alert.save(update_fields=['resolution_notes'])
        
        manager = AlertManager()
        manager.update_alert_status(alert, new_status, user=request.user, comment=resolution_notes)
        
        return Response({
            'success': True,
            'message': 'Alert resolved',
            'alert_id': alert.alert_id,
            'status': new_status
        })
    
    @action(detail=True, methods=['post'])
    def assign(self, request, pk=None):
        """Assign alert to a user"""
        alert = self.get_object()
        serializer = AlertAssignSerializer(data=request.data)
        
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
        
        assignee = serializer.validated_data['assigned_to']
        comment = serializer.validated_data.get('comment', '')
        
        manager = AlertManager()
        manager.assign_alert(alert, assignee, user=request.user, comment=comment)
        
        return Response({
            'success': True,
            'message': f'Alert assigned to {assignee.username}',
            'alert_id': alert.alert_id,
            'assigned_to': assignee.username
        })
    
    @action(detail=True, methods=['post'])
    def add_note(self, request, pk=None):
        """Add investigation note"""
        alert = self.get_object()
        note = request.data.get('note', '')
        
        if not note:
            return Response(
                {'error': 'Note is required'},
                status=status.HTTP_400_BAD_REQUEST
            )
        
        # Append to existing notes
        existing = alert.investigation_notes or ''
        timestamp = timezone.now().strftime('%Y-%m-%d %H:%M:%S')
        new_note = f"\n[{timestamp}] {request.user.username}: {note}"
        alert.investigation_notes = existing + new_note
        alert.save(update_fields=['investigation_notes'])
        
        # Create history
        from .models import AlertHistory
        AlertHistory.objects.create(
            alert=alert,
            user=request.user,
            action='NOTE_ADDED',
            new_value={'note': note}
        )
        
        return Response({
            'success': True,
            'message': 'Note added',
            'alert_id': alert.alert_id
        })
    
    @action(detail=False, methods=['get'])
    def statistics(self, request):
        """Get alert statistics"""
        manager = AlertManager()
        stats = manager.get_alert_statistics()
        return Response(stats)
    
    @action(detail=False, methods=['get'])
    def my_alerts(self, request):
        """Get alerts assigned to current user"""
        alerts = self.get_queryset().filter(assigned_to=request.user)
        serializer = AlertListSerializer(alerts, many=True)
        return Response(serializer.data)
    
    @action(detail=False, methods=['post'])
    def bulk_acknowledge(self, request):
        """Acknowledge multiple alerts"""
        alert_ids = request.data.get('alert_ids', [])
        
        if not alert_ids:
            return Response(
                {'error': 'alert_ids is required'},
                status=status.HTTP_400_BAD_REQUEST
            )
        
        manager = AlertManager()
        acknowledged = 0
        
        for alert_id in alert_ids:
            try:
                alert = Alert.objects.get(id=alert_id)
                if alert.status == 'NEW':
                    manager.update_alert_status(alert, 'ACKNOWLEDGED', user=request.user)
                    acknowledged += 1
            except Alert.DoesNotExist:
                continue
        
        return Response({
            'success': True,
            'acknowledged': acknowledged,
            'total': len(alert_ids)
        })
    
    @action(detail=True, methods=['get'])
    def history(self, request, pk=None):
        """Return history entries for a single alert"""
        alert = self.get_object()
        qs = AlertHistory.objects.filter(alert=alert).order_by('-created_at')
        serializer = AlertHistorySerializer(qs, many=True)
        return Response(serializer.data)

    @action(detail=False, methods=['get'])
    def export(self, request):
        format_ = request.query_params.get('format', 'json').lower()
        queryset = self.get_queryset()

        if format_ == 'csv':
            response = HttpResponse(content_type='text/csv')
            response['Content-Disposition'] = 'attachment; filename="alerts.csv"'
            writer = csv.writer(response)
            writer.writerow(['id', 'title', 'severity', 'status', 'risk_score', 'source_ip_hash', 'dest_ip_hash', 'created_at'])
            for alert in queryset:
                writer.writerow([
                    alert.id,
                    alert.title,
                    alert.severity,
                    alert.status,
                    alert.risk_score,
                    alert.source_ip_hash,
                    alert.dest_ip_hash,
                    alert.created_at.isoformat(),
                ])
            return response

        # JSON fallback
        serializer = AlertListSerializer(queryset, many=True)
        return Response(serializer.data)


class ThreatIntelligenceViewSet(viewsets.ModelViewSet):
    """ViewSet for threat intelligence"""
    queryset = ThreatIntelligence.objects.all()
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['indicator_type', 'severity', 'is_active']
    
    def get_serializer_class(self):
        if self.action == 'create':
            return ThreatIntelligenceCreateSerializer
        return ThreatIntelligenceSerializer
    
    def get_permissions(self):
        if self.action in ['create', 'update', 'partial_update', 'destroy']:
            return [IsAuthenticated(), IsAdminUser()]
        return [IsAuthenticated()]
    
    def get_queryset(self):
        queryset = super().get_queryset()
        
        # Filter expired
        active_only = self.request.query_params.get('active_only')
        if active_only and active_only.lower() == 'true':
            queryset = queryset.filter(
                is_active=True
            ).filter(
                models.Q(expires_at__isnull=True) | models.Q(expires_at__gt=timezone.now())
            )
        
        return queryset.order_by('-created_at')
    
    @action(detail=False, methods=['post'])
    def check(self, request):
        """Check if indicators match any threat intel"""
        indicators = request.data.get('indicators', [])
        
        if not indicators:
            return Response(
                {'error': 'indicators list is required'},
                status=status.HTTP_400_BAD_REQUEST
            )
        
        # Hash indicators and check
        import hashlib
        matches = []
        
        for indicator in indicators:
            value_hash = hashlib.sha256(str(indicator).encode()).hexdigest()[:32]
            
            threat = ThreatIntelligence.objects.filter(
                value_hash=value_hash,
                is_active=True
            ).first()
            
            if threat:
                matches.append({
                    'indicator': indicator,
                    'match': ThreatIntelligenceSerializer(threat).data
                })
        
        return Response({
            'checked': len(indicators),
            'matches': matches
        })

class ReportView(APIView):
    """
    Unified report endpoint.
    - Basic report: GET /api/detection/reports/?period=1hour
    - Enhanced report: GET /api/detection/reports/enhanced/?type=executive&period=1hour
      or GET /api/detection/reports/?type=executive&period=1hour
    """
    permission_classes = [IsAuthenticated]

    def get(self, request):
        print(f"ReportView called with path: {request.path}, params: {request.GET}")
        period = request.query_params.get('period', '1hour')
        report_type = request.query_params.get('type', 'technical')
        start_date = request.query_params.get('start_date')
        end_date = request.query_params.get('end_date')

        # Determine if this is an enhanced report request
        # Either the path contains '/enhanced/' or the type is not 'technical'
        is_enhanced = ('/enhanced/' in request.path) or (report_type != 'technical')

        # Validate period (common for both)
        valid_periods = ['1min', '5min', '15min', '1hour', '6hour', '24hour', '7day', '30day']
        if period not in valid_periods:
            return Response({'error': f'Invalid period. Must be one of: {", ".join(valid_periods)}'}, status=400)

        if is_enhanced:
            # Enhanced report validation
            valid_types = ['executive', 'technical', 'security', 'compliance', 'device_risk', 'traffic_analysis']
            if report_type not in valid_types:
                return Response({'error': f'Invalid type. Must be one of: {", ".join(valid_types)}'}, status=400)

            cache_key = f'enhanced_report_{report_type}_{period}_{start_date}_{end_date}'
            cache_timeout = 60 if period in ['1min', '5min'] else 300
            cached = cache.get(cache_key)
            if cached:
                return Response(cached)

            try:
                generator = EnhancedNetworkReportGenerator()
                report_data = generator.generate_report(
                    period=period,
                    report_type=report_type,
                    start_date=start_date,
                    end_date=end_date
                )
                serializer = EnhancedNetworkReportSerializer(report_data)
                cache.set(cache_key, serializer.data, cache_timeout)
                return Response(serializer.data)
            except Exception as e:
                logger.error(f"Error generating enhanced report: {e}")
                return Response({'error': str(e)}, status=500)

        else:
            # Standard report
            cache_key = f'network_report_{report_type}_{period}'
            cache_timeout = 60 if period in ['1min', '5min'] else 300
            cached = cache.get(cache_key)
            if cached:
                return Response(cached)

            try:
                generator = NetworkReportGenerator()
                report_data = generator.generate_report(period, report_type)
                serializer = NetworkReportSerializer(report_data)
                cache.set(cache_key, serializer.data, cache_timeout)
                return Response(serializer.data)
            except Exception as e:
                logger.error(f"Error generating report: {e}", exc_info=True)
                # Return empty structure
                empty_report = {
                    'period': period,
                    'generated_at': timezone.now().isoformat(),
                    'summary': {
                        'total_sessions': 0,
                        'total_bytes': 0,
                        'unique_devices': 0,
                        'avg_risk_score': 0,
                        'alerts_generated': 0,
                        'anomalies_detected': 0,
                    },
                    'traffic_volume': [],
                    'top_risky_devices': [],
                }
                return Response(empty_report)


# =============================================================================
# Unified Report Export View – handles both standard and enhanced exports
# =============================================================================

class ReportExportView(APIView):
    """
    Export reports in various formats.
    Supports both standard and enhanced reports via the 'type' parameter.
    """
    permission_classes = [IsAuthenticated]

    def get(self, request):
        print(f"🔍 ReportExportView called with params: {request.GET}")

        if request.path.endswith('/pdf/'):
            export_format = 'pdf'
        elif request.path.endswith('/csv/'):
            export_format = 'csv'
        elif request.path.endswith('/xlsx/'):
            export_format = 'xlsx'
        elif request.path.endswith('/html/'):
            export_format = 'html'
        elif request.path.endswith('/json/'):
            export_format = 'json'
        else:
            # fallback to query param
            export_format = request.query_params.get('format', 'json')
        period = request.query_params.get('period', '1hour')
        # export_format = request.query_params.get('format', 'json')
        report_type = request.query_params.get('type', 'technical')
        include_charts = request.query_params.get('include_charts', 'true').lower() == 'true'
        include_recommendations = request.query_params.get('include_recommendations', 'true').lower() == 'true'

        # Validate period
        valid_periods = ['1min', '5min', '15min', '1hour', '6hour', '24hour', '7day', '30day']
        if period not in valid_periods:
            return Response({'error': 'Invalid period'}, status=400)

        valid_formats = ['csv', 'json', 'pdf', 'xlsx', 'html']
        if export_format not in valid_formats:
            return Response({'error': f'Invalid format. Must be one of: {", ".join(valid_formats)}'}, status=400)

        # Determine if enhanced (type != technical)
        is_enhanced = report_type != 'technical'

        try:
            # Generate report data using the appropriate generator
            if is_enhanced:
                generator = EnhancedNetworkReportGenerator()
                report_data = generator.generate_report(period=period, report_type=report_type)
            else:
                generator = NetworkReportGenerator()
                report_data = generator.generate_report(period, report_type)

            timestamp = timezone.now().strftime('%Y%m%d_%H%M%S')
            filename = f"{report_type}_report_{period}_{timestamp}"

            # Delegate to format-specific methods
            if export_format == 'csv':
                return self._export_csv(report_data, filename, is_enhanced)
            elif export_format == 'json':
                return self._export_json(report_data, filename)
            elif export_format == 'pdf':
                return self._export_pdf(report_data, filename, is_enhanced, include_charts)
            elif export_format == 'xlsx':
                return self._export_xlsx(report_data, filename, is_enhanced)
            elif export_format == 'html':
                return self._export_html(report_data, filename, is_enhanced)
            else:
                return self._export_json(report_data, filename)

        except Exception as e:
            logger.error(f"Error exporting report: {e}", exc_info=True)
            return Response({'error': str(e)}, status=500)

    # -------------------------------------------------------------------------
    # Export helpers – adapted from EnhancedReportExportView and original
    # -------------------------------------------------------------------------

    def _export_csv(self, report_data, filename, is_enhanced):
        output = io.StringIO()
        writer = csv.writer(output)

        # Header
        writer.writerow(['Network Security Report'])
        writer.writerow(['Generated', report_data.get('generated_at', '')])
        if is_enhanced:
            writer.writerow(['Type', report_data.get('type', '')])
        writer.writerow(['Period', report_data.get('period', '')])
        writer.writerow([])

        # Summary section
        writer.writerow(['Summary'])
        summary = report_data.get('summary', {})
        for key, value in summary.items():
            writer.writerow([key.replace('_', ' ').title(), value])
        writer.writerow([])

        # If enhanced, add executive summary data
        if is_enhanced and 'executive_summary' in report_data:
            exec_summary = report_data['executive_summary']
            writer.writerow(['Executive Summary'])
            writer.writerow(['Overall Risk Level', exec_summary.get('overall_risk_level', 'N/A')])
            writer.writerow(['Risk Trend', exec_summary.get('risk_trend', 'stable')])
            writer.writerow(['Key Findings', ', '.join(exec_summary.get('key_findings', []))])
            writer.writerow([])

        # Top risky devices
        writer.writerow(['Top Risky Devices'])
        writer.writerow(['MAC Address', 'IP Address', 'Risk Score', 'Alert Count', 'Session Count', 'Last Seen'])
        for device in report_data.get('top_risky_devices', []):
            writer.writerow([
                device.get('mac_address', ''),
                device.get('ip_address', ''),
                device.get('risk_score', 0),
                device.get('alert_count', 0),
                device.get('session_count', 0),
                device.get('last_seen', ''),
            ])

        # Add insights if present (enhanced)
        if is_enhanced and 'insights' in report_data:
            writer.writerow([])
            writer.writerow(['AI Insights'])
            writer.writerow(['Title', 'Description', 'Confidence'])
            for insight in report_data.get('insights', []):
                writer.writerow([
                    insight.get('title', ''),
                    insight.get('description', ''),
                    f"{insight.get('confidence', 0):.0%}"
                ])

        response = HttpResponse(output.getvalue(), content_type='text/csv')
        response['Content-Disposition'] = f'attachment; filename="{filename}.csv"'
        return response

    def _export_json(self, report_data, filename):
        def serialize_dates(obj):
            if hasattr(obj, 'isoformat'):
                return obj.isoformat()
            return obj
        json_content = json.dumps(report_data, default=serialize_dates, indent=2)
        response = HttpResponse(json_content, content_type='application/json')
        response['Content-Disposition'] = f'attachment; filename="{filename}.json"'
        return response

    def _export_pdf(self, report_data, filename, is_enhanced, include_charts):
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.units import inch
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
            from reportlab.lib.enums import TA_CENTER
        except ImportError:
            logger.warning("reportlab not installed, falling back to JSON export")
            return self._export_json(report_data, filename)

        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=A4)
        elements = []
        styles = getSampleStyleSheet()

        # Title
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            spaceAfter=30,
            alignment=TA_CENTER,
        )
        elements.append(Paragraph('Network Security Report', title_style))

        # Metadata
        meta_style = ParagraphStyle('Meta', parent=styles['Normal'], fontSize=10, textColor=colors.gray)
        elements.append(Paragraph(f"Generated: {report_data.get('generated_at', '')}", meta_style))
        if is_enhanced:
            elements.append(Paragraph(f"Report Type: {report_data.get('type', '').title()}", meta_style))
        elements.append(Paragraph(f"Period: {report_data.get('period', '')}", meta_style))
        elements.append(Spacer(1, 20))

        # Executive Summary (if enhanced)
        if is_enhanced and 'executive_summary' in report_data:
            exec_summary = report_data['executive_summary']
            elements.append(Paragraph('Executive Summary', styles['Heading2']))
            elements.append(Paragraph(f"Overall Risk Level: {exec_summary.get('overall_risk_level', 'N/A')}", styles['Normal']))
            elements.append(Paragraph(f"Risk Trend: {exec_summary.get('risk_trend', 'stable').title()}", styles['Normal']))
            if exec_summary.get('key_findings'):
                elements.append(Paragraph('Key Findings:', styles['Heading3']))
                for finding in exec_summary['key_findings']:
                    elements.append(Paragraph(f"• {finding}", styles['Normal']))
            elements.append(Spacer(1, 20))

        # Summary Statistics
        elements.append(Paragraph('Summary Statistics', styles['Heading2']))
        summary = report_data.get('summary', {})
        summary_data = [
            ['Metric', 'Value'],
            ['Total Sessions', str(summary.get('total_sessions', 0))],
            ['Total Traffic', self._format_bytes(summary.get('total_bytes', 0))],
            ['Unique Devices', str(summary.get('unique_devices', 0))],
            ['Average Risk Score', f"{summary.get('avg_risk_score', 0):.2%}"],
            ['Alerts Generated', str(summary.get('alerts_generated', 0))],
            ['Anomalies Detected', str(summary.get('anomalies_detected', 0))],
        ]
        summary_table = Table(summary_data, colWidths=[3*inch, 2*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#366092')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#f8f9fa')),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#dee2e6')),
        ]))
        elements.append(summary_table)
        elements.append(Spacer(1, 20))

        # Top Risky Devices
        risky_devices = report_data.get('top_risky_devices', [])
        if risky_devices:
            elements.append(Paragraph('Top Risky Devices', styles['Heading2']))
            device_data = [['MAC Address', 'Risk Score', 'Alerts', 'Sessions']]
            for device in risky_devices[:10]:
                device_data.append([
                    device.get('mac_address', 'N/A')[:20],
                    f"{device.get('risk_score', 0):.2%}",
                    str(device.get('alert_count', 0)),
                    str(device.get('session_count', 0)),
                ])
            device_table = Table(device_data, colWidths=[2.5*inch, 1.2*inch, 1*inch, 1*inch])
            device_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#366092')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
            ]))
            elements.append(device_table)
            elements.append(Spacer(1, 20))

        # Recommendations (if enhanced)
        if is_enhanced and 'recommendations' in report_data:
            recommendations = report_data['recommendations']
            if recommendations:
                elements.append(Paragraph('Recommendations', styles['Heading2']))
                for rec in recommendations[:5]:
                    elements.append(Paragraph(
                        f"<b>[{rec.get('priority', '').upper()}]</b> {rec.get('title', '')}",
                        styles['Normal']
                    ))
                    elements.append(Paragraph(rec.get('description', ''), styles['Normal']))
                    elements.append(Spacer(1, 10))

        doc.build(elements)
        buffer.seek(0)
        response = HttpResponse(buffer.getvalue(), content_type='application/pdf')
        response['Content-Disposition'] = f'attachment; filename="{filename}.pdf"'
        return response

    def _export_xlsx(self, report_data, filename, is_enhanced):
        try:
            import openpyxl
            from openpyxl.styles import Font, PatternFill
            from openpyxl.utils import get_column_letter
        except ImportError:
            logger.warning("openpyxl not installed, falling back to CSV export")
            return self._export_csv(report_data, filename, is_enhanced)

        wb = openpyxl.Workbook()
        ws_summary = wb.active
        ws_summary.title = 'Summary'

        # Header
        ws_summary['A1'] = 'Network Security Report'
        ws_summary['A1'].font = Font(bold=True, size=16)
        ws_summary['A2'] = f"Generated: {report_data.get('generated_at', '')}"
        if is_enhanced:
            ws_summary['A3'] = f"Type: {report_data.get('type', '')}"
        ws_summary['A4'] = f"Period: {report_data.get('period', '')}"
        row = 6

        # Summary data
        summary = report_data.get('summary', {})
        for key, value in summary.items():
            ws_summary[f'A{row}'] = key.replace('_', ' ').title()
            ws_summary[f'B{row}'] = value
            row += 1

        # If enhanced, add executive summary
        if is_enhanced and 'executive_summary' in report_data:
            exec_summary = report_data['executive_summary']
            row += 1
            ws_summary[f'A{row}'] = 'Executive Summary'
            ws_summary[f'A{row}'].font = Font(bold=True)
            row += 1
            ws_summary[f'A{row}'] = 'Overall Risk Level'
            ws_summary[f'B{row}'] = exec_summary.get('overall_risk_level', 'N/A')
            row += 1
            ws_summary[f'A{row}'] = 'Risk Trend'
            ws_summary[f'B{row}'] = exec_summary.get('risk_trend', 'stable')
            row += 1
            ws_summary[f'A{row}'] = 'Key Findings'
            ws_summary[f'B{row}'] = ', '.join(exec_summary.get('key_findings', []))
            row += 1

        # Devices sheet
        ws_devices = wb.create_sheet('Risky Devices')
        headers = ['MAC Address', 'IP Address', 'Risk Score', 'Alert Count', 'Session Count', 'Last Seen']
        for col, header in enumerate(headers, 1):
            cell = ws_devices.cell(row=1, column=col, value=header)
            cell.font = Font(bold=True, color='FFFFFF')
            cell.fill = PatternFill(start_color='366092', end_color='366092', fill_type='solid')
        for row_num, device in enumerate(report_data.get('top_risky_devices', []), 2):
            ws_devices.cell(row=row_num, column=1, value=str(device.get('mac_address', '')))
            ws_devices.cell(row=row_num, column=2, value=str(device.get('ip_address', '')))
            ws_devices.cell(row=row_num, column=3, value=device.get('risk_score', 0))
            ws_devices.cell(row=row_num, column=4, value=device.get('alert_count', 0))
            ws_devices.cell(row=row_num, column=5, value=device.get('session_count', 0))
            ws_devices.cell(row=row_num, column=6, value=str(device.get('last_seen', '')))

        # Auto-adjust column widths
        for ws in [ws_summary, ws_devices]:
            for column in ws.columns:
                max_len = 0
                col_letter = get_column_letter(column[0].column)
                for cell in column:
                    try:
                        if len(str(cell.value)) > max_len:
                            max_len = len(str(cell.value))
                    except:
                        pass
                ws.column_dimensions[col_letter].width = min(max_len + 2, 50)

        output = io.BytesIO()
        wb.save(output)
        output.seek(0)
        response = HttpResponse(
            output.getvalue(),
            content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
        )
        response['Content-Disposition'] = f'attachment; filename="{filename}.xlsx"'
        return response

    def _export_html(self, report_data, filename, is_enhanced):
        summary = report_data.get('summary', {})
        risky_devices = report_data.get('top_risky_devices', [])

        device_rows = ""
        for device in risky_devices[:10]:
            risk_score = device.get('risk_score', 0) or 0
            risk_class = 'risk-high' if risk_score > 0.7 else 'risk-medium' if risk_score > 0.4 else 'risk-low'
            device_rows += f"""
                <tr>
                    <td><code>{device.get('mac_address', 'N/A')}</code></td>
                    <td><code>{device.get('ip_address', 'N/A')}</code></td>
                    <td class="{risk_class}">{risk_score:.1%}</td>
                    <td>{device.get('alert_count', 0)}</td>
                    <td>{device.get('session_count', 0)}</td>
                </tr>
            """

        html_content = f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <title>Network Security Report</title>
            <style>
                body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; margin: 40px; background: #f5f5f5; }}
                .container {{ max-width: 1000px; margin: 0 auto; background: white; padding: 40px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
                h1 {{ color: #1a1a2e; border-bottom: 3px solid #00b4d8; padding-bottom: 10px; }}
                h2 {{ color: #1a1a2e; margin-top: 30px; }}
                .summary-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin: 20px 0; }}
                .stat-card {{ background: #f8f9fa; padding: 20px; border-radius: 8px; text-align: center; }}
                .stat-value {{ font-size: 2em; font-weight: bold; color: #00b4d8; }}
                .stat-label {{ color: #666; }}
                table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
                th {{ background: #366092; color: white; padding: 12px; text-align: left; }}
                td {{ padding: 12px; border-bottom: 1px solid #dee2e6; }}
                tr:nth-child(even) {{ background: #f8f9fa; }}
                code {{ background: #e9ecef; padding: 2px 6px; border-radius: 4px; }}
                .risk-high {{ color: #ef4444; font-weight: bold; }}
                .risk-medium {{ color: #f97316; }}
                .risk-low {{ color: #22c55e; }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>🛡️ Network Security Report</h1>
                <p>Generated: {report_data.get('generated_at', 'N/A')} | Period: {report_data.get('period', 'N/A')}</p>
                {f'<p>Report Type: {report_data.get("type", "technical").title()}</p>' if is_enhanced else ''}
                
                <h2>Summary</h2>
                <div class="summary-grid">
                    <div class="stat-card">
                        <div class="stat-value">{summary.get('total_sessions', 0):,}</div>
                        <div class="stat-label">Total Sessions</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-value">{self._format_bytes(summary.get('total_bytes', 0))}</div>
                        <div class="stat-label">Total Traffic</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-value">{summary.get('unique_devices', 0):,}</div>
                        <div class="stat-label">Unique Devices</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-value">{(summary.get('avg_risk_score', 0) * 100):.1f}%</div>
                        <div class="stat-label">Avg Risk Score</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-value" style="color: #ef4444;">{summary.get('alerts_generated', 0)}</div>
                        <div class="stat-label">Alerts</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-value" style="color: #7c3aed;">{summary.get('anomalies_detected', 0)}</div>
                        <div class="stat-label">Anomalies</div>
                    </div>
                </div>
                
                {self._executive_summary_html(report_data) if is_enhanced else ''}
                
                <h2>Top Risky Devices</h2>
                <table>
                    <thead>
                        <tr>
                            <th>MAC Address</th>
                            <th>IP Address</th>
                            <th>Risk Score</th>
                            <th>Alerts</th>
                            <th>Sessions</th>
                        </tr>
                    </thead>
                    <tbody>
                        {device_rows if device_rows else '<tr><td colspan="5" style="text-align:center; color:#666;">No risky devices detected</td></tr>'}
                    </tbody>
                </table>
                
                {self._insights_html(report_data) if is_enhanced else ''}
                {self._recommendations_html(report_data) if is_enhanced else ''}
                
                <p style="text-align: center; color: #666; margin-top: 40px;">
                    Generated by WiFi DPS Network Security Platform
                </p>
            </div>
        </body>
        </html>
        """
        response = HttpResponse(html_content, content_type='text/html')
        response['Content-Disposition'] = f'attachment; filename="{filename}.html"'
        return response

    def _executive_summary_html(self, report_data):
        exec_summary = report_data.get('executive_summary', {})
        if not exec_summary:
            return ""
        risk_level = exec_summary.get('overall_risk_level', 'low').lower()
        html = f"""
        <div class="exec-summary">
            <h2>Executive Summary</h2>
            <p><span class="risk-badge {risk_level}">{exec_summary.get('overall_risk_level', 'N/A')} RISK</span> &nbsp; Risk Trend: {exec_summary.get('risk_trend', 'stable').title()}</p>
            <h3>Key Findings</h3>
            <ul class="findings-list">
                {''.join(f'<li>{finding}</li>' for finding in exec_summary.get('key_findings', []))}
            </ul>
            <h3>Recommended Actions</h3>
            <ul class="actions-list">
                {''.join(f'<li>{action}</li>' for action in exec_summary.get('action_items', []))}
            </ul>
        </div>
        """
        return html

    def _insights_html(self, report_data):
        insights = report_data.get('insights', [])
        if not insights:
            return ""
        html = "<h2>AI-Powered Insights</h2>"
        for insight in insights:
            severity_class = 'critical' if insight.get('severity') == 'critical' else ''
            html += f"""
            <div class="insight {severity_class}">
                <strong>{insight.get('title', '')}</strong>
                <p>{insight.get('description', '')}</p>
                <small>Confidence: {insight.get('confidence', 0):.0%}</small>
            </div>
            """
        return html

    def _recommendations_html(self, report_data):
        recommendations = report_data.get('recommendations', [])
        if not recommendations:
            return ""
        html = "<h2>Recommendations</h2>"
        for rec in recommendations:
            priority = rec.get('priority', 'medium').upper()
            html += f"""
            <div class="recommendation">
                <strong>[{priority}] {rec.get('title', '')}</strong>
                <p>{rec.get('description', '')}</p>
                <small>Impact: {rec.get('impact', '')} | Effort: {rec.get('effort', '').title()}</small>
            </div>
            """
        return html

    def _format_bytes(self, bytes_val):
        if not bytes_val:
            return "0 B"
        try:
            bytes_val = int(bytes_val)
        except (ValueError, TypeError):
            return "0 B"
        if bytes_val == 0:
            return "0 B"
        units = ['B', 'KB', 'MB', 'GB', 'TB']
        unit_index = 0
        size = float(bytes_val)
        while size >= 1024 and unit_index < len(units) - 1:
            size /= 1024
            unit_index += 1
        return f"{size:.1f} {units[unit_index]}"