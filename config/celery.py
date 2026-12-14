import os
from celery import Celery
from celery.schedules import crontab

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings.development')

app = Celery('wifi_threat_detection')
app.config_from_object('django.conf:settings', namespace='CELERY')
app.autodiscover_tasks()

app.conf.beat_schedule = {
    # --- Analysis / reports (existing) ---
    'periodic-analysis-every-minute': {
        'task': 'apps.collector.tasks.periodic_analysis',
        'schedule': 60.0,
    },
    'report-1min': {
        'task': 'apps.collector.tasks.generate_network_report',
        'schedule': 60.0,
        'args': ('1min',),
    },
    'report-1hour': {
        'task': 'apps.collector.tasks.generate_network_report',
        'schedule': 3600.0,
        'args': ('1hour',),
    },

    # --- Dashboard tiers (new) ---
    # Live tier: 10s. Populates `dashboard:live:default` with a 30s TTL,
    # so a dropped tick still serves fresh-ish data on the next request.
    'dashboard-live': {
        'task': 'apps.dashboard.tasks.update_live_dashboard',
        'schedule': 10.0,
    },
    # Summary tier: 60s, 120s TTL.
    'dashboard-summary': {
        'task': 'apps.dashboard.tasks.update_summary_dashboard',
        'schedule': 60.0,
    },
    # Analytics tier: 5 min, 600s TTL.
    'dashboard-analytics': {
        'task': 'apps.dashboard.tasks.update_analytics_dashboard',
        'schedule': 300.0,
    },

    # --- Cleanup (existing) ---
    'cleanup-daily': {
        'task': 'apps.core.tasks.cleanup_old_data',
        'schedule': crontab(hour=2, minute=0),
    },
}

app.conf.timezone = 'UTC'