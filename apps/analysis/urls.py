from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import SessionViewSet, FlowFeaturesViewSet, DataExportView

router = DefaultRouter()
router.register(r'sessions', SessionViewSet, basename='session')
router.register(r'flows', FlowFeaturesViewSet, basename='flow')

urlpatterns = [
    path('', include(router.urls)),
    path('analysis/export/', DataExportView.as_view(), name='data-export'),
]