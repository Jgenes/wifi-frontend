from django.db import models
from django.contrib.auth.models import User
from apps.core.models import UUIDModel, TimeStampedModel
from apps.analysis.models import Session, FlowFeatures


class MLModel(UUIDModel, TimeStampedModel):
    """
    Registered ML models for detection
    Implements FR-12: Detection engine with trained models
    """
    
    class ModelTypes(models.TextChoices):
        ISOLATION_FOREST = 'ISOLATION_FOREST', 'Isolation Forest'
        ONE_CLASS_SVM = 'ONE_CLASS_SVM', 'One-Class SVM'
        AUTOENCODER = 'AUTOENCODER', 'Autoencoder'
        RANDOM_FOREST = 'RANDOM_FOREST', 'Random Forest'
        GRADIENT_BOOST = 'GRADIENT_BOOST', 'Gradient Boosting'
        ENSEMBLE = 'ENSEMBLE', 'Ensemble Model'
    
    class Status(models.TextChoices):
        TRAINING = 'TRAINING', 'Training'
        ACTIVE = 'ACTIVE', 'Active'
        DEPRECATED = 'DEPRECATED', 'Deprecated'
        FAILED = 'FAILED', 'Failed'
    
    name = models.CharField(max_length=200)
    version = models.CharField(max_length=50, db_index=True)
    model_type = models.CharField(max_length=30, choices=ModelTypes.choices)
    description = models.TextField(blank=True)
    
    # Model file
    model_file = models.FileField(upload_to='ml_models/', null=True, blank=True)
    scaler_file = models.FileField(upload_to='ml_models/scalers/', null=True, blank=True)
    
    # Performance metrics
    accuracy = models.FloatField(null=True, blank=True)
    precision = models.FloatField(null=True, blank=True)
    recall = models.FloatField(null=True, blank=True)
    f1_score = models.FloatField(null=True, blank=True)
    auc_roc = models.FloatField(null=True, blank=True)
    
    # Training info
    training_samples = models.IntegerField(default=0)
    feature_names = models.JSONField(default=list)
    hyperparameters = models.JSONField(default=dict)
    training_completed_at = models.DateTimeField(null=True, blank=True)
    
    # Status
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.TRAINING
    )
    is_default = models.BooleanField(default=False)
    
    class Meta:
        db_table = 'ml_models'
        ordering = ['-created_at']
        unique_together = ['name', 'version']
        verbose_name = 'ML Model'
        verbose_name_plural = 'ML Models'
    
    def __str__(self):
        return f"{self.name} v{self.version}"
    
    def save(self, *args, **kwargs):
        if self.is_default:
            MLModel.objects.filter(is_default=True).exclude(pk=self.pk).update(is_default=False)
        super().save(*args, **kwargs)


class DetectionResult(UUIDModel, TimeStampedModel):
    """
    Results from ML model inference
    Implements FR-11: Near-real-time inference pipeline
    """
    
    model = models.ForeignKey(
        MLModel,
        on_delete=models.CASCADE,
        related_name='results'
    )
    session = models.ForeignKey(
        Session,
        on_delete=models.CASCADE,
        related_name='detection_results',
        null=True,
        blank=True
    )
    flow = models.ForeignKey(
        FlowFeatures,
        on_delete=models.CASCADE,
        related_name='detection_results',
        null=True,
        blank=True
    )
    
    # Scores
    anomaly_score = models.FloatField(db_index=True)
    risk_score = models.FloatField(db_index=True)
    confidence = models.FloatField(default=0.0)
    
    # Classification
    prediction = models.CharField(max_length=50, db_index=True)
    predicted_class = models.CharField(max_length=100, blank=True)
    
    # Feature importance
    top_features = models.JSONField(default=list)
    
    # Processing metadata
    inference_time_ms = models.FloatField(null=True, blank=True)
    batch_id = models.CharField(max_length=100, blank=True, db_index=True)
    
    class Meta:
        db_table = 'detection_results'
        ordering = ['-created_at']
        verbose_name = 'Detection Result'
        verbose_name_plural = 'Detection Results'
        indexes = [
            models.Index(fields=['-created_at', 'prediction']),
            models.Index(fields=['risk_score', '-created_at']),
            models.Index(fields=['batch_id']),
        ]
    
    def __str__(self):
        return f"Detection: {self.prediction} ({self.risk_score:.2f})"


class Alert(UUIDModel, TimeStampedModel):
    """
    Security alerts generated from detection
    Implements FR-14, FR-15, FR-16, FR-17
    """
    
    class Severity(models.TextChoices):
        LOW = 'LOW', 'Low'
        MEDIUM = 'MEDIUM', 'Medium'
        HIGH = 'HIGH', 'High'
        CRITICAL = 'CRITICAL', 'Critical'
    
    class Status(models.TextChoices):
        NEW = 'NEW', 'New'
        ACKNOWLEDGED = 'ACKNOWLEDGED', 'Acknowledged'
        INVESTIGATING = 'INVESTIGATING', 'Investigating'
        RESOLVED = 'RESOLVED', 'Resolved'
        FALSE_POSITIVE = 'FALSE_POSITIVE', 'False Positive'
        CLOSED = 'CLOSED', 'Closed'
    
    alert_id = models.CharField(max_length=50, unique=True, db_index=True)
    
    # Related entities
    detection_result = models.ForeignKey('DetectionResult', on_delete=models.CASCADE, related_name='alerts')
    session = models.ForeignKey('analysis.Session', on_delete=models.CASCADE, null=True, blank=True)
    flow = models.ForeignKey('analysis.FlowFeatures', on_delete=models.CASCADE, null=True, blank=True)
    
    # Alert details
    title = models.CharField(max_length=300)
    description = models.TextField()
    severity = models.CharField(max_length=20, choices=Severity.choices, db_index=True)
    risk_score = models.FloatField(db_index=True)
    
    # Indicators (FR-15)
    indicator_summary = models.JSONField(default=dict)
    affected_assets = models.JSONField(default=list)

    data_source = models.ForeignKey('collector.DataSource', on_delete=models.SET_NULL,
                                    null=True, blank=True, related_name='alerts')
    preprocessing_version = models.CharField(max_length=50, blank=True)
    feature_set_version = models.CharField(max_length=50, blank=True)
    threshold_version = models.CharField(max_length=50, blank=True)
    
    # Model info for audit (FR-18)
    model_version = models.CharField(max_length=50)
    feature_set = models.JSONField(default=list)

    source_ip_hash = models.CharField(max_length=64, blank=True, db_index=True)
    source_mac_hash = models.CharField(max_length=64, blank=True, db_index=True)
    dest_ip_hash = models.CharField(max_length=64, blank=True, db_index=True)
    dest_mac_hash = models.CharField(max_length=64, blank=True, db_index=True)
    
    # Status tracking
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.NEW,
        db_index=True
    )
    assigned_to = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='assigned_alerts'
    )
    
    # Timestamps
    acknowledged_at = models.DateTimeField(null=True, blank=True)
    resolved_at = models.DateTimeField(null=True, blank=True)
    
    # Notes
    investigation_notes = models.TextField(blank=True)
    resolution_notes = models.TextField(blank=True)
    
    class Meta:
        db_table = 'alerts'
        verbose_name = 'Alert'
        verbose_name_plural = 'Alerts'
        indexes = [
            models.Index(fields=['-created_at', 'severity']),
            models.Index(fields=['status', '-created_at']),
            models.Index(fields=['status', 'severity']),
            models.Index(fields=['session']),
            models.Index(fields=['flow']),
            models.Index(fields=['assigned_to', 'status']),
        ]
    
    def __str__(self):
        return f"{self.alert_id}: {self.title[:50]}"


class AlertHistory(UUIDModel, TimeStampedModel):
    """Track all changes to alerts (FR-18: Audit trail)"""
    
    alert = models.ForeignKey(
        Alert,
        on_delete=models.CASCADE,
        related_name='history'
    )
    user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True
    )
    action = models.CharField(max_length=100)
    old_value = models.JSONField(null=True, blank=True)
    new_value = models.JSONField(null=True, blank=True)
    comment = models.TextField(blank=True)
    
    class Meta:
        db_table = 'alert_history'
        ordering = ['-created_at']
        verbose_name = 'Alert History'
        verbose_name_plural = 'Alert Histories'
    
    def __str__(self):
        return f"{self.alert.alert_id} - {self.action}"


class ThreatIntelligence(UUIDModel, TimeStampedModel):
    """
    Known threat indicators for enhanced detection
    """
    
    class IndicatorTypes(models.TextChoices):
        IP = 'IP', 'IP Address'
        DOMAIN = 'DOMAIN', 'Domain'
        PORT = 'PORT', 'Port'
        PATTERN = 'PATTERN', 'Traffic Pattern'
        SIGNATURE = 'SIGNATURE', 'Signature'
    
    indicator_type = models.CharField(max_length=20, choices=IndicatorTypes.choices)
    value = models.CharField(max_length=500, db_index=True)
    value_hash = models.CharField(max_length=64, db_index=True)
    description = models.TextField(blank=True)
    severity = models.CharField(
        max_length=20,
        choices=Alert.Severity.choices,
        default=Alert.Severity.MEDIUM
    )
    source = models.CharField(max_length=200)
    is_active = models.BooleanField(default=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    tags = models.JSONField(default=list, blank=True)
    
    class Meta:
        db_table = 'threat_intelligence'
        verbose_name = 'Threat Intelligence'
        verbose_name_plural = 'Threat Intelligence'
        indexes = [
            models.Index(fields=['indicator_type', 'value_hash']),
            models.Index(fields=['is_active', 'expires_at']),
        ]
    
    def __str__(self):
        return f"{self.indicator_type}: {self.value[:50]}"
    
    def save(self, *args, **kwargs):
        import hashlib
        self.value_hash = hashlib.sha256(self.value.encode()).hexdigest()[:32]
        super().save(*args, **kwargs)


class NetworkReport(UUIDModel, TimeStampedModel):
    """
    Cached network reports
    Optional: For storing pre-generated reports
    """
    
    class Periods(models.TextChoices):
        ONE_MIN = '1min', '1 Minute'
        FIVE_MIN = '5min', '5 Minutes'
        FIFTEEN_MIN = '15min', '15 Minutes'
        ONE_HOUR = '1hour', '1 Hour'
        TWENTY_FOUR_HOUR = '24hour', '24 Hours'
    
    period = models.CharField(
        max_length=20,
        choices=Periods.choices,
        db_index=True
    )
    generated_at = models.DateTimeField(auto_now_add=True)
    
    # Summary data
    summary = models.JSONField(default=dict)
    
    # Time series data
    traffic_volume = models.JSONField(default=list)
    
    # Top devices
    top_risky_devices = models.JSONField(default=list)
    
    # Report metadata
    start_time = models.DateTimeField()
    end_time = models.DateTimeField()
    
    class Meta:
        db_table = 'network_reports'
        ordering = ['-generated_at']
        indexes = [
            models.Index(fields=['period', '-generated_at']),
        ]
    
    def __str__(self):
        return f"Report {self.period} - {self.generated_at}"

class ReportTemplate(UUIDModel, TimeStampedModel):
    """Saved report templates"""
    name = models.CharField(max_length=255)
    description = models.TextField(blank=True)
    report_type = models.CharField(max_length=50)
    config = models.JSONField(default=dict)
    is_default = models.BooleanField(default=False)
    created_by = models.ForeignKey(User, on_delete=models.CASCADE)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        ordering = ['-created_at']


class ScheduledReport(UUIDModel, TimeStampedModel):
    """Scheduled report configuration"""
    
    class Schedule(models.TextChoices):
        DAILY = 'daily', 'Daily'
        WEEKLY = 'weekly', 'Weekly'
        MONTHLY = 'monthly', 'Monthly'
    
    name = models.CharField(max_length=255)
    template = models.ForeignKey(ReportTemplate, on_delete=models.CASCADE, null=True, blank=True)
    report_type = models.CharField(max_length=50)
    period = models.CharField(max_length=20)
    export_format = models.CharField(max_length=10, default='pdf')
    schedule = models.CharField(max_length=20, choices=Schedule.choices)
    recipients = models.JSONField(default=list)  # List of email addresses
    is_active = models.BooleanField(default=True)
    last_run = models.DateTimeField(null=True, blank=True)
    next_run = models.DateTimeField()
    created_by = models.ForeignKey(User, on_delete=models.CASCADE)
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        ordering = ['-created_at']


class ReportHistory(UUIDModel, TimeStampedModel):
    """Generated report history"""
    report_type = models.CharField(max_length=50)
    period = models.CharField(max_length=20)
    export_format = models.CharField(max_length=10)
    file_path = models.CharField(max_length=500)
    file_size = models.IntegerField()
    generated_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True)
    generated_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        ordering = ['-generated_at']
        verbose_name_plural = 'Report histories'