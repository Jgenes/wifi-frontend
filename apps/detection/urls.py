from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import (
    MLModelViewSet,
    DetectionResultViewSet,
    AlertViewSet,
    ThreatIntelligenceViewSet,
    ReportView,
    ReportExportView,
)

router = DefaultRouter()
router.register(r'models', MLModelViewSet, basename='ml-model')
router.register(r'detections', DetectionResultViewSet, basename='detection')
router.register(r'alerts', AlertViewSet, basename='alert')
router.register(r'threat-intel', ThreatIntelligenceViewSet, basename='threat-intel')

urlpatterns = [
    # Both endpoints use the same ReportView
    path('detection/reports/', ReportView.as_view(), name='report'),
    path('detection/reports/export/pdf/', ReportExportView.as_view(), name='export-pdf'),
    path('detection/reports/export/csv/', ReportExportView.as_view(), name='export-csv'),
    path('detection/reports/export/xlsx/', ReportExportView.as_view(), name='export-xlsx'),
    path('detection/reports/export/html/', ReportExportView.as_view(), name='export-html'),
    path('detection/reports/export/json/', ReportExportView.as_view(), name='export-json'),
    path('detection/reports/export/', ReportExportView.as_view(), name='report-export'),

    # Router URLs
    path('', include(router.urls)),
]