# apps/dashboard/tasks.py
from celery import shared_task
from django.core.cache import cache

from .views import (
    CACHE_KEY_LIVE, CACHE_KEY_SUMMARY, CACHE_KEY_ANALYTICS,
    TTL_LIVE, TTL_SUMMARY, TTL_ANALYTICS,
    build_live_payload, build_summary_payload, build_analytics_payload,
)


@shared_task
def update_live_dashboard():
    cache.set(CACHE_KEY_LIVE, build_live_payload(), TTL_LIVE)


@shared_task
def update_summary_dashboard():
    cache.set(CACHE_KEY_SUMMARY, build_summary_payload(), TTL_SUMMARY)


@shared_task
def update_analytics_dashboard():
    cache.set(CACHE_KEY_ANALYTICS, build_analytics_payload(), TTL_ANALYTICS)