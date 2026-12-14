import logging
from datetime import timedelta
from celery import shared_task
from django.utils import timezone
from django.conf import settings

logger = logging.getLogger(__name__)


@shared_task(name='apps.core.tasks.cleanup_old_data')
def cleanup_old_data():
    """
    Clean up old data based on retention policy
    Runs daily via Celery Beat
    """
    from apps.collector.models import RawLogFile, ConnectionRecord
    from apps.analysis.models import Session, FlowFeatures
    from apps.detection.models import DetectionResult
    from apps.core.models import AuditLog, ProcessingStatus
    
    retention_days = getattr(settings, 'DATA_RETENTION_DAYS', 90)
    cutoff_date = timezone.now() - timedelta(days=retention_days)
    
    logger.info(f"Starting cleanup for data older than {retention_days} days")
    
    stats = {}
    
    try:
        # Clean up old connection records
        deleted, _ = ConnectionRecord.objects.filter(
            created_at__lt=cutoff_date
        ).delete()
        stats['connection_records'] = deleted
        
        # Clean up old sessions
        deleted, _ = Session.objects.filter(
            created_at__lt=cutoff_date
        ).delete()
        stats['sessions'] = deleted
        
        # Clean up old flow features
        deleted, _ = FlowFeatures.objects.filter(
            created_at__lt=cutoff_date
        ).delete()
        stats['flow_features'] = deleted
        
        # Clean up old detection results
        deleted, _ = DetectionResult.objects.filter(
            created_at__lt=cutoff_date
        ).delete()
        stats['detection_results'] = deleted
        
        # Clean up old processing status entries
        deleted, _ = ProcessingStatus.objects.filter(
            created_at__lt=cutoff_date
        ).delete()
        stats['processing_status'] = deleted
        
        # Clean up old audit logs (keep longer - 1 year)
        audit_cutoff = timezone.now() - timedelta(days=365)
        deleted, _ = AuditLog.objects.filter(
            created_at__lt=audit_cutoff
        ).delete()
        stats['audit_logs'] = deleted
        
        # Archive old log files (mark as archived, don't delete)
        updated = RawLogFile.objects.filter(
            created_at__lt=cutoff_date,
            status='PROCESSED'
        ).update(status='ARCHIVED')
        stats['log_files_archived'] = updated
        
        logger.info(f"Cleanup completed: {stats}")
        return {'success': True, 'stats': stats}
        
    except Exception as e:
        logger.error(f"Cleanup failed: {e}")
        return {'success': False, 'error': str(e)}


@shared_task(name='apps.core.tasks.health_check')
def health_check():
    """System health check task"""
    from django.db import connection
    from django.core.cache import cache
    
    results = {
        'timestamp': timezone.now().isoformat(),
        'database': False,
        'cache': False,
    }
    
    # Check database
    try:
        with connection.cursor() as cursor:
            cursor.execute('SELECT 1')
        results['database'] = True
    except Exception as e:
        logger.error(f"Database health check failed: {e}")
    
    # Check cache
    try:
        cache.set('health_check', 'ok', 10)
        if cache.get('health_check') == 'ok':
            results['cache'] = True
    except Exception as e:
        logger.error(f"Cache health check failed: {e}")
    
    return results