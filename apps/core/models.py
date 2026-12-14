from django.db import models
from django.contrib.auth.models import User
from django.utils import timezone
import uuid
import hashlib


class TimeStampedModel(models.Model):
    """Abstract base class with created and modified timestamps"""
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        abstract = True


class UUIDModel(models.Model):
    """Abstract base class with UUID primary key"""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    class Meta:
        abstract = True


class AuditLog(UUIDModel, TimeStampedModel):
    """Audit trail for all system actions (FR-18)"""
    
    class ActionTypes(models.TextChoices):
        DATA_UPLOAD = 'DATA_UPLOAD', 'Data Upload'
        FEATURE_EXTRACTION = 'FEATURE_EXTRACTION', 'Feature Extraction'
        ML_INFERENCE = 'ML_INFERENCE', 'ML Inference'
        ALERT_GENERATED = 'ALERT_GENERATED', 'Alert Generated'
        ALERT_REVIEWED = 'ALERT_REVIEWED', 'Alert Reviewed'
        CONFIG_CHANGED = 'CONFIG_CHANGED', 'Configuration Changed'
        USER_LOGIN = 'USER_LOGIN', 'User Login'
        USER_LOGOUT = 'USER_LOGOUT', 'User Logout'
        USER_ACTION = 'USER_ACTION', 'User Action'
        SYSTEM_EVENT = 'SYSTEM_EVENT', 'System Event'
    
    user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='audit_logs'
    )
    action_type = models.CharField(
        max_length=50,
        choices=ActionTypes.choices,
        db_index=True
    )
    description = models.TextField()
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=500, blank=True)
    request_method = models.CharField(max_length=10, blank=True)
    request_path = models.CharField(max_length=500, blank=True)
    request_data = models.JSONField(null=True, blank=True)
    response_data = models.JSONField(null=True, blank=True)
    status_code = models.IntegerField(null=True, blank=True)
    duration_ms = models.FloatField(null=True, blank=True)
    
    class Meta:
        db_table = 'audit_logs'
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['-created_at', 'action_type']),
            models.Index(fields=['user', '-created_at']),
            models.Index(fields=['ip_address', '-created_at']),
        ]
    
    def __str__(self):
        return f"{self.action_type} - {self.created_at}"


class SystemConfiguration(UUIDModel, TimeStampedModel):
    """System-wide configuration settings"""
    
    key = models.CharField(max_length=100, unique=True)
    value = models.JSONField()
    value_type = models.CharField(max_length=20, default='string')
    description = models.TextField(blank=True)
    is_active = models.BooleanField(default=True)
    is_sensitive = models.BooleanField(default=False)
    
    class Meta:
        db_table = 'system_configurations'
        verbose_name = 'System Configuration'
        verbose_name_plural = 'System Configurations'
    
    def __str__(self):
        return self.key
    
    @classmethod
    def get_value(cls, key, default=None):
        """Get configuration value by key"""
        try:
            config = cls.objects.get(key=key, is_active=True)
            return config.value
        except cls.DoesNotExist:
            return default
    
    @classmethod
    def set_value(cls, key, value, description='', value_type='string'):
        """Set configuration value"""
        config, created = cls.objects.update_or_create(
            key=key,
            defaults={
                'value': value,
                'value_type': value_type,
                'description': description,
            }
        )
        return config


class ProcessingStatus(UUIDModel, TimeStampedModel):
    """Track processing status for various operations"""
    
    class StatusTypes(models.TextChoices):
        PENDING = 'PENDING', 'Pending'
        PROCESSING = 'PROCESSING', 'Processing'
        COMPLETED = 'COMPLETED', 'Completed'
        FAILED = 'FAILED', 'Failed'
        CANCELLED = 'CANCELLED', 'Cancelled'
    
    operation_type = models.CharField(max_length=100, db_index=True)
    operation_id = models.CharField(max_length=100, db_index=True)
    status = models.CharField(
        max_length=20,
        choices=StatusTypes.choices,
        default=StatusTypes.PENDING,
        db_index=True
    )
    progress = models.IntegerField(default=0)  # 0-100
    message = models.TextField(blank=True)
    error_message = models.TextField(blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    
    class Meta:
        db_table = 'processing_status'
        ordering = ['-created_at']
        unique_together = ['operation_type', 'operation_id']
    
    def __str__(self):
        return f"{self.operation_type}:{self.operation_id} - {self.status}"
    
    def start(self):
        """Mark operation as started"""
        self.status = self.StatusTypes.PROCESSING
        self.started_at = timezone.now()
        self.save(update_fields=['status', 'started_at', 'updated_at'])
    
    def complete(self, message=''):
        """Mark operation as completed"""
        self.status = self.StatusTypes.COMPLETED
        self.progress = 100
        self.message = message
        self.completed_at = timezone.now()
        self.save(update_fields=['status', 'progress', 'message', 'completed_at', 'updated_at'])
    
    def fail(self, error_message):
        """Mark operation as failed"""
        self.status = self.StatusTypes.FAILED
        self.error_message = error_message
        self.completed_at = timezone.now()
        self.save(update_fields=['status', 'error_message', 'completed_at', 'updated_at'])
    
    def update_progress(self, progress, message=''):
        """Update progress percentage"""
        self.progress = min(max(progress, 0), 100)
        if message:
            self.message = message
        self.save(update_fields=['progress', 'message', 'updated_at'])