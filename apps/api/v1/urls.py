from django.urls import path, include
from rest_framework.routers import DefaultRouter
from rest_framework_simplejwt.views import (
    TokenObtainPairView,
    TokenRefreshView,
    TokenVerifyView,
)

from .views import (
    DataSourceViewSet,
    LogUploadView,
    RawLogFileViewSet,
    ConnectionRecordViewSet,
    SessionViewSet,
    FlowFeaturesViewSet,
    AlertViewSet,
    MLModelViewSet,
    DashboardView,
    DataExportView,
)

router = DefaultRouter()
router.register(r'data-sources', DataSourceViewSet, basename='data-source')
router.register(r'log-files', RawLogFileViewSet, basename='log-file')
router.register(r'connections', ConnectionRecordViewSet, basename='connection')
router.register(r'sessions', SessionViewSet, basename='session')
router.register(r'flows', FlowFeaturesViewSet, basename='flow')
router.register(r'alerts', AlertViewSet, basename='alert')
router.register(r'models', MLModelViewSet, basename='model')

urlpatterns = [
    # Router URLs
    path('', include(router.urls)),
    
    # Authentication
    path('auth/token/', TokenObtainPairView.as_view(), name='token_obtain_pair'),
    path('auth/token/refresh/', TokenRefreshView.as_view(), name='token_refresh'),
    path('auth/token/verify/', TokenVerifyView.as_view(), name='token_verify'),
    
    # Upload endpoint
    path('upload/', LogUploadView.as_view(), name='log-upload'),
    
    # Dashboard
    path('dashboard/', DashboardView.as_view(), name='dashboard'),
    
    # Export
    path('export/', DataExportView.as_view(), name='data-export'),
]