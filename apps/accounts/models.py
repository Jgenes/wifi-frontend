from django.db import models
from django.contrib.auth.models import User
from apps.core.models import UUIDModel, TimeStampedModel


class UserProfile(UUIDModel, TimeStampedModel):
    """Extended user profile for additional settings"""
    
    class Roles(models.TextChoices):
        ADMIN = 'ADMIN', 'Administrator'
        ANALYST = 'ANALYST', 'Security Analyst'
        RESEARCHER = 'RESEARCHER', 'Researcher'
        VIEWER = 'VIEWER', 'Viewer'
    
    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE,
        related_name='profile'
    )
    role = models.CharField(
        max_length=20,
        choices=Roles.choices,
        default=Roles.VIEWER
    )
    department = models.CharField(max_length=100, blank=True)
    phone = models.CharField(max_length=20, blank=True)
    
    # Notification preferences
    email_alerts = models.BooleanField(default=True)
    email_critical_only = models.BooleanField(default=False)
    
    # API access
    api_access_enabled = models.BooleanField(default=True)
    api_rate_limit = models.IntegerField(default=1000)  # requests per hour
    
    class Meta:
        db_table = 'user_profiles'
        verbose_name = 'User Profile'
        verbose_name_plural = 'User Profiles'
    
    def __str__(self):
        return f"{self.user.username} - {self.role}"


class APIKey(UUIDModel, TimeStampedModel):
    """API keys for programmatic access"""
    
    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name='api_keys'
    )
    name = models.CharField(max_length=100)
    key = models.CharField(max_length=100, unique=True, db_index=True)
    is_active = models.BooleanField(default=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    
    # Permissions
    can_upload = models.BooleanField(default=True)
    can_read = models.BooleanField(default=True)
    can_export = models.BooleanField(default=False)
    
    class Meta:
        db_table = 'api_keys'
        verbose_name = 'API Key'
        verbose_name_plural = 'API Keys'
    
    def __str__(self):
        return f"{self.user.username} - {self.name}"