import logging
from celery import shared_task
from django.utils import timezone
from datetime import timedelta

logger = logging.getLogger(__name__)


@shared_task(name='apps.detection.tasks.update_threat_intelligence')
def update_threat_intelligence():
    """
    Update threat intelligence from external sources
    Runs hourly via Celery Beat
    """
    from .models import ThreatIntelligence
    
    logger.info("Updating threat intelligence...")
    
    # Expire old indicators
    expired = ThreatIntelligence.objects.filter(
        expires_at__lt=timezone.now(),
        is_active=True
    ).update(is_active=False)
    
    logger.info(f"Expired {expired} threat indicators")
    
    # Here you would typically fetch from external threat feeds
    # For now, just log that we checked
    
    return {
        'status': 'success',
        'expired_indicators': expired
    }


@shared_task(name='apps.detection.tasks.generate_daily_report')
def generate_daily_report():
    """
    Generate daily security report
    Runs at 6 AM via Celery Beat
    """
    from .models import Alert
    from apps.analysis.models import Session
    from django.db.models import Count, Avg
    
    yesterday = timezone.now() - timedelta(days=1)
    
    # Get yesterday's stats
    alerts = Alert.objects.filter(created_at__gte=yesterday)
    sessions = Session.objects.filter(start_time__gte=yesterday)
    
    report = {
        'date': yesterday.date().isoformat(),
        'alerts': {
            'total': alerts.count(),
            'by_severity': dict(
                alerts.values('severity').annotate(count=Count('id')).values_list('severity', 'count')
            ),
            'by_status': dict(
                alerts.values('status').annotate(count=Count('id')).values_list('status', 'count')
            ),
            'critical_count': alerts.filter(severity='CRITICAL').count(),
            'high_count': alerts.filter(severity='HIGH').count(),
        },
        'sessions': {
            'total': sessions.count(),
            'average_risk_score': sessions.filter(risk_score__isnull=False).aggregate(
                avg=Avg('risk_score')
            )['avg'],
            'high_risk_count': sessions.filter(risk_score__gte=0.7).count(),
        }
    }
    
    logger.info(f"Daily report generated: {report}")
    
    # Here you would typically:
    # - Save report to database
    # - Send email to administrators
    # - Push to monitoring system
    
    return report


@shared_task(name='apps.detection.tasks.check_threat_intel_matches')
def check_threat_intel_matches(session_id: str):
    """
    Check a session against threat intelligence
    """
    from apps.analysis.models import Session
    from .models import ThreatIntelligence
    
    try:
        session = Session.objects.get(id=session_id)
    except Session.DoesNotExist:
        return {'status': 'error', 'message': 'Session not found'}
    
    # Get indicators to check
    indicators = [
        session.device_hash,
        session.ap_id,
    ]
    
    # Check connections for destination patterns
    connections = session.connections.all()[:100]
    for conn in connections:
        indicators.append(conn.resp_h_hash)
        indicators.append(str(conn.resp_p))
    
    # Check against threat intel
    import hashlib
    matches = []
    
    for indicator in indicators:
        if not indicator:
            continue
            
        value_hash = hashlib.sha256(str(indicator).encode()).hexdigest()[:32]
        
        threat = ThreatIntelligence.objects.filter(
            value_hash=value_hash,
            is_active=True
        ).first()
        
        if threat:
            matches.append({
                'indicator': indicator,
                'threat_type': threat.indicator_type,
                'severity': threat.severity,
                'description': threat.description,
            })
    
    return {
        'session_id': str(session_id),
        'matches': matches,
        'match_count': len(matches)
    }


@shared_task(name='apps.detection.tasks.auto_close_old_alerts')
def auto_close_old_alerts():
    """
    Auto-close resolved alerts older than 30 days
    """
    from .models import Alert
    
    cutoff = timezone.now() - timedelta(days=30)
    
    closed = Alert.objects.filter(
        status='RESOLVED',
        resolved_at__lt=cutoff
    ).update(status='CLOSED')
    
    logger.info(f"Auto-closed {closed} old resolved alerts")
    
    return {'closed': closed}