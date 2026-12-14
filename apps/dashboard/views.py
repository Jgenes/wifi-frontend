"""
Dashboard views
Implements FR-16: Dashboard/web panel with alerts, risk scores, trends

ARCHITECTURE (this version):
- The old single /dashboard/ endpoint is now a thin compatibility shim.
- Data is split into three tiers by refresh rate, each served from cache
  and (optionally) precomputed by a Celery beat task:

    LIVE      (10s)  -> counters, realtime 1m/5m/1h, recent_alerts
    SUMMARY   (60s)  -> risk_distribution, processing_status
    ANALYTICS (5m)   -> alert_trend, hourly_activity, top_access_points,
                        active_model, total_* counters

- Query fixes:
    * _get_realtime_metrics(): 6 queries -> 2 (one aggregate per model,
      all three periods computed with conditional filters).
    * FlowFeatures.count() / ConnectionRecord.count() moved off the fast
      path into the analytics tier.
    * All helpers are module-level so both views and Celery tasks can
      call them without instantiating a view.
"""
import logging
from datetime import timedelta

from django.utils import timezone
from django.db.models import Avg, Count, Sum, Q, Max
from django.db.models.functions import TruncDate, TruncHour
from django.db.models import Prefetch
from django.core.cache import cache

from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated
from rest_framework.pagination import LimitOffsetPagination

from apps.analysis.models import Session, FlowFeatures
from apps.detection.models import Alert, MLModel
from apps.collector.models import RawLogFile, ConnectionRecord, DataSource
from apps.detection.serializers import AlertListSerializer
from apps.analysis.serializers import SessionListSerializer

logger = logging.getLogger(__name__)


# Cache keys + TTLs. TTL is ~3x the intended refresh, so a dropped Celery
# tick still serves fresh-ish data instead of causing a cache miss storm.
CACHE_KEY_LIVE = 'dashboard:live:default'
CACHE_KEY_SUMMARY = 'dashboard:summary'
CACHE_KEY_ANALYTICS = 'dashboard:analytics'
TTL_LIVE = 30
TTL_SUMMARY = 120
TTL_ANALYTICS = 600

DEFAULT_ALERTS_LIMIT = 20

OPEN_ALERT_STATUSES = ('NEW', 'ACKNOWLEDGED', 'INVESTIGATING')


ALERT_LIST_ONLY_FIELDS = (
    'id', 'alert_id', 'title', 'severity', 'risk_score', 'status',
    'created_at', 'acknowledged_at', 'resolved_at',
    'source_ip_hash', 'assigned_to__username',
    'session__session_id', 'session__device_hash', 'session__device_mac_hash',
    'session__ap_identifier', 'session__metadata',
    'detection_result__prediction', 'detection_result__confidence',
    'detection_result__anomaly_score', 'detection_result__top_features',
)


# ---------------------------------------------------------------------------
# Queryset helpers
# ---------------------------------------------------------------------------

def alert_list_queryset():
    """Base queryset for alert-list style views (N+1-safe)."""
    return Alert.objects.select_related(
        'session', 'detection_result', 'assigned_to'
    ).prefetch_related(
        Prefetch(
            'session__connections',
            queryset=ConnectionRecord.objects.order_by('id'),
            to_attr='prefetched_connections',
        )
    ).only(*ALERT_LIST_ONLY_FIELDS)


# ---------------------------------------------------------------------------
# Payload builders (module-level so tasks can import them)
# ---------------------------------------------------------------------------

def _get_recent_alerts(limit, offset):
    """One page of alerts + total count."""
    qs = alert_list_queryset().order_by('-created_at')
    total = qs.count()
    page = list(qs[offset:offset + limit])
    return page, total


def _get_realtime_metrics():
    """
    Compute 1min / 5min / 1hour metrics in exactly 2 queries total
    (one aggregate for Session, one for Alert). Each period is a
    conditional filter on the same aggregate, instead of a separate
    query per period (was 6).
    """
    now = timezone.now()
    m1 = now - timedelta(minutes=1)
    m5 = now - timedelta(minutes=5)
    h1 = now - timedelta(hours=1)

    s = Session.objects.aggregate(
        new_sessions_1min=Count('id', filter=Q(start_time__gte=m1)),
        new_sessions_5min=Count('id', filter=Q(start_time__gte=m5)),
        new_sessions_1hour=Count('id', filter=Q(start_time__gte=h1)),
        avg_risk_1min=Avg('risk_score', filter=Q(start_time__gte=m1)),
        avg_risk_5min=Avg('risk_score', filter=Q(start_time__gte=m5)),
        avg_risk_1hour=Avg('risk_score', filter=Q(start_time__gte=h1)),
        high_risk_1min=Count('id', filter=Q(start_time__gte=m1, risk_score__gte=0.7)),
        high_risk_5min=Count('id', filter=Q(start_time__gte=m5, risk_score__gte=0.7)),
        high_risk_1hour=Count('id', filter=Q(start_time__gte=h1, risk_score__gte=0.7)),
    )
    a = Alert.objects.aggregate(
        new_alerts_1min=Count('id', filter=Q(created_at__gte=m1)),
        new_alerts_5min=Count('id', filter=Q(created_at__gte=m5)),
        new_alerts_1hour=Count('id', filter=Q(created_at__gte=h1)),
        critical_1min=Count('id', filter=Q(created_at__gte=m1, severity='CRITICAL')),
        critical_5min=Count('id', filter=Q(created_at__gte=m5, severity='CRITICAL')),
        critical_1hour=Count('id', filter=Q(created_at__gte=h1, severity='CRITICAL')),
        high_1min=Count('id', filter=Q(created_at__gte=m1, severity='HIGH')),
        high_5min=Count('id', filter=Q(created_at__gte=m5, severity='HIGH')),
        high_1hour=Count('id', filter=Q(created_at__gte=h1, severity='HIGH')),
    )

    def block(period):
        return {
            'new_sessions': s[f'new_sessions_{period}'] or 0,
            'avg_risk_score': round(s[f'avg_risk_{period}'] or 0, 4),
            'high_risk_sessions': s[f'high_risk_{period}'] or 0,
            'new_alerts': a[f'new_alerts_{period}'] or 0,
            'critical_alerts': a[f'critical_{period}'] or 0,
            'high_alerts': a[f'high_{period}'] or 0,
        }

    return {'1min': block('1min'), '5min': block('5min'), '1hour': block('1hour')}


def _get_live_counters(today_start):
    """
    The handful of numbers the stat cards need, computed in 2 queries.
    These belong on the 10s path because open_alerts / critical_alerts
    change in real time.
    """
    session_agg = Session.objects.aggregate(
        sessions_today=Count('id', filter=Q(start_time__gte=today_start)),
        avg_risk=Avg('risk_score', filter=Q(risk_score__isnull=False)),
        high_risk_sessions=Count('id', filter=Q(risk_score__gte=0.7)),
    )
    alert_agg = Alert.objects.aggregate(
        alerts_today=Count('id', filter=Q(created_at__gte=today_start)),
        open_alerts=Count('id', filter=Q(status__in=OPEN_ALERT_STATUSES)),
        critical_alerts=Count(
            'id',
            filter=Q(severity='CRITICAL', status__in=OPEN_ALERT_STATUSES),
        ),
        high_alerts=Count(
            'id',
            filter=Q(severity='HIGH', status__in=OPEN_ALERT_STATUSES),
        ),
    )
    return {
        'open_alerts': alert_agg['open_alerts'] or 0,
        'critical_alerts': alert_agg['critical_alerts'] or 0,
        'high_alerts': alert_agg['high_alerts'] or 0,
        'alerts_today': alert_agg['alerts_today'] or 0,
        'sessions_today': session_agg['sessions_today'] or 0,
        'avg_risk_score': round(session_agg['avg_risk'] or 0, 4),
        'high_risk_sessions': session_agg['high_risk_sessions'] or 0,
    }


def _get_risk_distribution():
    agg = Session.objects.filter(risk_score__isnull=False).aggregate(
        low=Count('id', filter=Q(risk_score__lt=0.3)),
        medium=Count('id', filter=Q(risk_score__gte=0.3, risk_score__lt=0.6)),
        high=Count('id', filter=Q(risk_score__gte=0.6, risk_score__lt=0.8)),
        critical=Count('id', filter=Q(risk_score__gte=0.8)),
    )
    return {
        'low': agg['low'] or 0,
        'medium': agg['medium'] or 0,
        'high': agg['high'] or 0,
        'critical': agg['critical'] or 0,
    }


def _get_processing_status():
    agg = RawLogFile.objects.aggregate(
        total_files=Count('id'),
        processed=Count('id', filter=Q(status='PROCESSED')),
        processing=Count('id', filter=Q(status='PROCESSING')),
        failed=Count('id', filter=Q(status='FAILED')),
        pending=Count('id', filter=Q(status__in=['UPLOADED', 'QUEUED'])),
    )
    return {
        'total_files': agg['total_files'] or 0,
        'processed': agg['processed'] or 0,
        'processing': agg['processing'] or 0,
        'failed': agg['failed'] or 0,
        'pending': agg['pending'] or 0,
    }


def _get_alert_trend(start_date):
    return list(
        Alert.objects
        .filter(created_at__gte=start_date)
        .annotate(date=TruncDate('created_at'))
        .values('date')
        .annotate(
            total=Count('id'),
            critical=Count('id', filter=Q(severity='CRITICAL')),
            high=Count('id', filter=Q(severity='HIGH')),
            medium=Count('id', filter=Q(severity='MEDIUM')),
            low=Count('id', filter=Q(severity='LOW')),
        )
        .order_by('date')
    )


def _get_hourly_activity():
    start = timezone.now() - timedelta(hours=24)
    return list(
        Session.objects
        .filter(start_time__gte=start)
        .annotate(hour=TruncHour('start_time'))
        .values('hour')
        .annotate(session_count=Count('id'), avg_risk=Avg('risk_score'))
        .order_by('hour')
    )


def _get_top_access_points():
    return list(
        Alert.objects
        .filter(session__isnull=False)
        .values('session__ap_identifier')
        .annotate(
            alert_count=Count('id'),
            critical_count=Count('id', filter=Q(severity='CRITICAL')),
            avg_risk=Avg('risk_score'),
        )
        .order_by('-alert_count')[:10]
    )


def _get_active_model_info():
    model = MLModel.objects.filter(is_default=True, status='ACTIVE').first()
    if not model:
        return None
    return {
        'name': model.name,
        'version': model.version,
        'type': model.model_type,
        'accuracy': model.accuracy,
        'precision': model.precision,
        'recall': model.recall,
        'f1_score': model.f1_score,
        'training_samples': model.training_samples,
        'trained_at': (
            model.training_completed_at.isoformat()
            if model.training_completed_at else None
        ),
    }


def _get_totals():
    """
    Slow full-table aggregates. Deliberately NOT on the live path —
    these go in the analytics tier with a 5-minute cache.
    """
    session_agg = Session.objects.aggregate(
        total_sessions=Count('id'),
        total_bytes=Sum('bytes_up') + Sum('bytes_down'),
    )
    alert_total = Alert.objects.aggregate(total=Count('id'))['total'] or 0
    return {
        'total_sessions': session_agg['total_sessions'] or 0,
        'total_bytes_transferred': session_agg['total_bytes'] or 0,
        'total_alerts': alert_total,
        'total_flows': FlowFeatures.objects.count(),
        'total_connections': ConnectionRecord.objects.count(),
    }


# ---------------------------------------------------------------------------
# Tier payload builders
# ---------------------------------------------------------------------------

def build_live_payload(limit=DEFAULT_ALERTS_LIMIT, offset=0):
    now = timezone.now()
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)

    alerts, alerts_count = _get_recent_alerts(limit, offset)

    return {
        'counters': _get_live_counters(today_start),
        'realtime': _get_realtime_metrics(),
        'recent_alerts': {
            'count': alerts_count,
            'limit': limit,
            'offset': offset,
            'results': AlertListSerializer(alerts, many=True).data,
        },
        'generated_at': now.isoformat(),
    }


def build_summary_payload():
    return {
        'risk_distribution': _get_risk_distribution(),
        'processing_status': _get_processing_status(),
        'generated_at': timezone.now().isoformat(),
    }


def build_analytics_payload():
    now = timezone.now()
    week_ago = now - timedelta(days=7)
    return {
        'alert_trend': _get_alert_trend(week_ago),
        'hourly_activity': _get_hourly_activity(),
        'top_access_points': _get_top_access_points(),
        'active_model': _get_active_model_info(),
        'totals': _get_totals(),
        'generated_at': now.isoformat(),
    }


def build_legacy_payload(limit=DEFAULT_ALERTS_LIMIT, offset=0):
    """Assemble the original /dashboard/ response shape from the three tiers."""
    live = build_live_payload(limit, offset)
    summary = build_summary_payload()
    analytics = build_analytics_payload()
    counters = live['counters']
    totals = analytics['totals']

    return {
        'summary': {
            'total_sessions': totals['total_sessions'],
            'sessions_today': counters['sessions_today'],
            'total_flows': totals['total_flows'],
            'total_connections': totals['total_connections'],
            'total_alerts': totals['total_alerts'],
            'open_alerts': counters['open_alerts'],
            'critical_alerts': counters['critical_alerts'],
            'high_alerts': counters['high_alerts'],
            'alerts_today': counters['alerts_today'],
            'average_risk_score': counters['avg_risk_score'],
            'high_risk_sessions': counters['high_risk_sessions'],
            'total_bytes_transferred': totals['total_bytes_transferred'],
        },
        'recent_alerts': live['recent_alerts'],
        'alert_trend': analytics['alert_trend'],
        'risk_distribution': summary['risk_distribution'],
        'top_access_points': analytics['top_access_points'],
        'processing_status': summary['processing_status'],
        'active_model': analytics['active_model'],
        'hourly_activity': analytics['hourly_activity'],
        'realtime': live['realtime'],
        'generated_at': timezone.now().isoformat(),
        'cache_hit': False,
    }


# ---------------------------------------------------------------------------
# Cache helpers
# ---------------------------------------------------------------------------

def _cached(key, ttl, builder):
    data = cache.get(key)
    if data is not None:
        return data
    data = builder()
    cache.set(key, data, ttl)
    return data


# ---------------------------------------------------------------------------
# Views
# ---------------------------------------------------------------------------

class LiveDashboardView(APIView):
    """
    Fast tier — polled every 10s by the frontend.
    Served from cache; Celery should populate `dashboard:live:default`.
    Non-default pagination bypasses the cache (edge case).
    """
    permission_classes = [IsAuthenticated]

    def get(self, request):
        limit = int(request.query_params.get('limit', DEFAULT_ALERTS_LIMIT))
        offset = int(request.query_params.get('offset', 0))

        if limit == DEFAULT_ALERTS_LIMIT and offset == 0:
            data = _cached(CACHE_KEY_LIVE, TTL_LIVE, build_live_payload)
        else:
            data = build_live_payload(limit, offset)

        return Response(data)


class SummaryDashboardView(APIView):
    """Medium tier — polled every 60s."""
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response(
            _cached(CACHE_KEY_SUMMARY, TTL_SUMMARY, build_summary_payload)
        )


class AnalyticsDashboardView(APIView):
    """Cold tier — polled every 5 minutes."""
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response(
            _cached(CACHE_KEY_ANALYTICS, TTL_ANALYTICS, build_analytics_payload)
        )


class DashboardView(APIView):
    """
    DEPRECATED. Kept so the current frontend keeps working.

    The frontend should migrate to:
        GET /dashboard/live/       (every 10s)
        GET /dashboard/summary/    (every 60s)
        GET /dashboard/analytics/  (every 5 min)
    """
    permission_classes = [IsAuthenticated]

    def get(self, request):
        limit = int(request.query_params.get('limit', DEFAULT_ALERTS_LIMIT))
        offset = int(request.query_params.get('offset', 0))
        return Response(build_legacy_payload(limit, offset))


# ---------------------------------------------------------------------------
# Existing secondary views (unchanged)
# ---------------------------------------------------------------------------

class DashboardAlertsView(APIView):
    """Alert-focused dashboard view with pagination support."""
    permission_classes = [IsAuthenticated]
    pagination_class = LimitOffsetPagination

    def get(self, request):
        severity = request.query_params.get('severity')
        status_filter = request.query_params.get('status')

        queryset = Alert.objects.all()
        if severity:
            queryset = queryset.filter(severity=severity.upper())
        if status_filter:
            queryset = queryset.filter(status=status_filter.upper())

        severity_summary = dict(
            queryset.values('severity').annotate(count=Count('id'))
            .values_list('severity', 'count')
        )
        status_summary = dict(
            queryset.values('status').annotate(count=Count('id'))
            .values_list('status', 'count')
        )

        unassigned = queryset.filter(
            assigned_to__isnull=True,
            status__in=['NEW', 'ACKNOWLEDGED'],
        ).count()

        paginator = self.pagination_class()
        recent_qs = queryset.select_related(
            'session', 'detection_result', 'assigned_to'
        ).only(*ALERT_LIST_ONLY_FIELDS).order_by('-created_at')
        paginated = paginator.paginate_queryset(recent_qs, request, view=self)
        serializer = AlertListSerializer(paginated, many=True)

        return paginator.get_paginated_response({
            'severity_summary': severity_summary,
            'status_summary': status_summary,
            'unassigned_count': unassigned,
            'total': queryset.count(),
            'results': serializer.data,
        })


class DashboardSessionsView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        now = timezone.now()
        today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        sessions_today = Session.objects.filter(start_time__gte=today_start)

        by_ap = list(
            sessions_today.values('ap_identifier')
            .annotate(
                count=Count('id'),
                avg_risk=Avg('risk_score'),
                total_bytes=Sum('bytes_up') + Sum('bytes_down'),
            )
            .order_by('-count')[:10]
        )
        by_label = dict(
            Session.objects.values('label').annotate(count=Count('id'))
            .values_list('label', 'count')
        )
        high_risk = Session.objects.filter(
            risk_score__gte=0.7
        ).order_by('-risk_score')[:10].values(
            'session_id', 'device_hash', 'ap_identifier', 'risk_score', 'start_time'
        )

        return Response({
            'sessions_today': sessions_today.count(),
            'by_access_point': by_ap,
            'by_label': by_label,
            'high_risk_sessions': list(high_risk),
        })


class DashboardDataSourcesView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        sources = DataSource.objects.annotate(
            file_count=Count('log_files'),
            processed_count=Count('log_files', filter=Q(log_files__status='PROCESSED')),
            record_count=Sum('log_files__records_count'),
        ).values(
            'id', 'name', 'source_type', 'is_active', 'last_seen',
            'file_count', 'processed_count', 'record_count',
        )
        return Response({
            'data_sources': list(sources),
            'total_active': DataSource.objects.filter(is_active=True).count(),
        })


class HealthCheckView(APIView):
    permission_classes = []

    def get(self, request):
        from django.db import connection
        health = {'status': 'healthy', 'timestamp': timezone.now().isoformat(), 'checks': {}}

        try:
            with connection.cursor() as cursor:
                cursor.execute('SELECT 1')
            health['checks']['database'] = {'status': 'ok'}
        except Exception as e:
            health['checks']['database'] = {'status': 'error', 'message': str(e)}
            health['status'] = 'unhealthy'

        try:
            cache.set('health_check', 'ok', 10)
            if cache.get('health_check') == 'ok':
                health['checks']['cache'] = {'status': 'ok'}
            else:
                health['checks']['cache'] = {'status': 'error', 'message': 'Cache read failed'}
        except Exception as e:
            health['checks']['cache'] = {'status': 'error', 'message': str(e)}

        try:
            model = MLModel.objects.filter(is_default=True, status='ACTIVE').first()
            if model:
                health['checks']['ml_model'] = {
                    'status': 'ok', 'model': model.name, 'version': model.version,
                }
            else:
                health['checks']['ml_model'] = {'status': 'warning', 'message': 'No active model'}
        except Exception as e:
            health['checks']['ml_model'] = {'status': 'error', 'message': str(e)}

        return Response(health)


class RealtimeDashboardView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        cached_stats = cache.get('realtime_stats')
        if cached_stats:
            return Response(cached_stats)
        from apps.collector.tasks import update_realtime_stats
        return Response(update_realtime_stats())


class NetworkReportView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        period = request.query_params.get('period', '1hour')
        valid_periods = ['1min', '5min', '15min', '1hour', '24hour']
        if period not in valid_periods:
            return Response(
                {'error': f'Invalid period. Choose from: {valid_periods}'},
                status=400,
            )
        cached = cache.get(f'network_report_{period}')
        if cached:
            return Response(cached)
        from apps.collector.tasks import generate_network_report
        return Response(generate_network_report(period))


class LiveAlertsView(APIView):
    permission_classes = [IsAuthenticated]
    pagination_class = LimitOffsetPagination

    def get(self, request):
        period = request.query_params.get('period', '1hour')
        severity = request.query_params.get('severity')
        status_filter = request.query_params.get('status')

        now = timezone.now()
        periods = {
            '1min': timedelta(minutes=1),
            '5min': timedelta(minutes=5),
            '15min': timedelta(minutes=15),
            '1hour': timedelta(hours=1),
            '24hour': timedelta(hours=24),
        }
        start_time = now - periods.get(period, timedelta(hours=1))

        alerts = Alert.objects.filter(created_at__gte=start_time).select_related(
            'session', 'detection_result', 'assigned_to'
        ).only(*ALERT_LIST_ONLY_FIELDS).order_by('-created_at')

        if severity:
            alerts = alerts.filter(severity=severity.upper())
        if status_filter:
            alerts = alerts.filter(status=status_filter.upper())

        paginator = self.pagination_class()
        paginated = paginator.paginate_queryset(alerts, request, view=self)
        serializer = AlertListSerializer(paginated, many=True)

        return paginator.get_paginated_response({
            'period': period,
            'start_time': start_time.isoformat(),
            'end_time': now.isoformat(),
            'total': alerts.count(),
            'results': serializer.data,
        })


class LiveSessionsView(APIView):
    permission_classes = [IsAuthenticated]
    pagination_class = LimitOffsetPagination

    def get(self, request):
        period = request.query_params.get('period', '1hour')
        now = timezone.now()
        periods = {
            '1min': timedelta(minutes=1),
            '5min': timedelta(minutes=5),
            '15min': timedelta(minutes=15),
            '1hour': timedelta(hours=1),
            '24hour': timedelta(hours=24),
        }
        start_time = now - periods.get(period, timedelta(hours=1))

        sessions = Session.objects.filter(
            start_time__gte=start_time
        ).exclude(
            session_id__startswith='synthetic_'
        ).exclude(
            metadata__is_external=True
        ).select_related(
            'ap', 'data_source'
        ).order_by('-start_time')

        stats = sessions.aggregate(
            count=Count('id'),
            avg_risk=Avg('risk_score'),
            max_risk=Max('risk_score'),
        )
        risk_dist = sessions.aggregate(
            low=Count('id', filter=Q(risk_score__lt=0.3)),
            medium=Count('id', filter=Q(risk_score__gte=0.3, risk_score__lt=0.6)),
            high=Count('id', filter=Q(risk_score__gte=0.6, risk_score__lt=0.8)),
            critical=Count('id', filter=Q(risk_score__gte=0.8)),
            unscored=Count('id', filter=Q(risk_score__isnull=True)),
        )

        paginator = self.pagination_class()
        paginated = paginator.paginate_queryset(sessions, request, view=self)
        serializer = SessionListSerializer(paginated, many=True)

        return paginator.get_paginated_response({
            'period': period,
            'start_time': start_time.isoformat(),
            'end_time': now.isoformat(),
            'summary': {
                'total_sessions': stats['count'] or 0,
                'avg_risk_score': round(stats['avg_risk'] or 0, 4),
                'max_risk_score': round(stats['max_risk'] or 0, 4),
                'risk_distribution': {
                    'low': risk_dist['low'] or 0,
                    'medium': risk_dist['medium'] or 0,
                    'high': risk_dist['high'] or 0,
                    'critical': risk_dist['critical'] or 0,
                    'unscored': risk_dist['unscored'] or 0,
                },
            },
            'results': serializer.data,
        })