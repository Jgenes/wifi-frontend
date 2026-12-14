from django.urls import path
from .views import (
    # New tiered endpoints
    LiveDashboardView, SummaryDashboardView, AnalyticsDashboardView,
    # Deprecated shim (kept so current frontend keeps working)
    DashboardView,
    # Existing secondary views
    DashboardAlertsView, DashboardSessionsView,
    DashboardDataSourcesView, HealthCheckView,
    RealtimeDashboardView, NetworkReportView,
    LiveAlertsView, LiveSessionsView,
)

urlpatterns = [
    # --- New tiered dashboard endpoints ---
    # Live tier: polled every 10s by the frontend.
    path('dashboard/live/', LiveDashboardView.as_view(), name='dashboard-live'),
    # Summary tier: polled every 60s.
    path('dashboard/summary/', SummaryDashboardView.as_view(), name='dashboard-summary'),
    # Analytics tier: polled every 5 min.
    path('dashboard/analytics/', AnalyticsDashboardView.as_view(), name='dashboard-analytics'),

    # --- Deprecated: assemble from the three tiers above. Remove once the
    #     frontend has migrated to the endpoints above.
    path('dashboard/', DashboardView.as_view(), name='dashboard'),

    # --- Existing secondary endpoints (unchanged) ---
    path('dashboard/realtime/', RealtimeDashboardView.as_view(), name='dashboard-realtime'),
    path('dashboard/alerts/', DashboardAlertsView.as_view(), name='dashboard-alerts'),
    path('dashboard/alerts/live/', LiveAlertsView.as_view(), name='live-alerts'),
    path('dashboard/sessions/', DashboardSessionsView.as_view(), name='dashboard-sessions'),
    path('dashboard/sessions/live/', LiveSessionsView.as_view(), name='live-sessions'),
    path('dashboard/data-sources/', DashboardDataSourcesView.as_view(), name='dashboard-sources'),
    path('reports/', NetworkReportView.as_view(), name='network-report'),
    path('health/', HealthCheckView.as_view(), name='health-check'),
]