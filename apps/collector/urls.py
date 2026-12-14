from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import (
    DataSourceViewSet, LogUploadView, RawLogFileViewSet,
    ConnectionRecordViewSet, RADIUSRecordViewSet,
    DNSRecordViewSet, HTTPRecordViewSet, SSLRecordViewSet,
    NoticeRecordViewSet, SensorHeartbeatView, WeirdRecordViewSet, DHCPRecordViewSet
)

router = DefaultRouter()
router.register(r'data-sources', DataSourceViewSet, basename='data-source')
router.register(r'log-files', RawLogFileViewSet, basename='log-file')
router.register(r'connections', ConnectionRecordViewSet, basename='connection')
router.register(r'radius-records', RADIUSRecordViewSet, basename='radius-record')
router.register(r'dns-records', DNSRecordViewSet, basename='dns-record')
router.register(r'http-records', HTTPRecordViewSet, basename='http-record')
router.register(r'ssl-records', SSLRecordViewSet, basename='ssl-record')
router.register(r'notice-records', NoticeRecordViewSet, basename='notice-record')
router.register(r'weird-records', WeirdRecordViewSet, basename='weird-record')
router.register(r'dhcp-records', DHCPRecordViewSet, basename='dhcp-record')

urlpatterns = [
    path('', include(router.urls)),
    path('upload/', LogUploadView.as_view(), name='log-upload'),
    path('heartbeat/', SensorHeartbeatView.as_view(), name='sensor-heartbeat'),
]