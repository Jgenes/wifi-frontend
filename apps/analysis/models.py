from django.db import models
from django.contrib.postgres.fields import ArrayField
from apps.core.models import UUIDModel, TimeStampedModel
from apps.collector.models import ConnectionRecord


class AccessPoint(UUIDModel, TimeStampedModel):
    """Physical or logical access point (FR-02, FR-03)"""
    ap_id = models.CharField(max_length=100, unique=True, db_index=True)
    ap_name = models.CharField(max_length=200)
    location = models.CharField(max_length=200, blank=True)
    campus_zone = models.CharField(max_length=100, blank=True)
    is_active = models.BooleanField(default=True)
    metadata = models.JSONField(default=dict, blank=True)

    class Meta:
        db_table = 'access_points'

    def __str__(self):
        return self.ap_name or self.ap_id


class Session(UUIDModel, TimeStampedModel):
    """
    Aggregated session-level data
    Implements FR-05: Session features including duration, frequency, etc.
    """
    
    class Labels(models.TextChoices):
        UNKNOWN = 'unknown', 'Unknown'
        NORMAL = 'normal', 'Normal'
        ANOMALY = 'anomaly', 'Anomaly'
        ATTACK = 'attack', 'Attack'
        SUSPICIOUS = 'suspicious', 'Suspicious'
    
    session_id = models.CharField(max_length=100, unique=True, db_index=True)
    
    # Anonymized identifiers (NFR-01)
    device_hash = models.CharField(max_length=64, db_index=True)
    device_mac_hash = models.CharField(max_length=64, blank=True, default='', db_index=True,
                                       help_text="Hashed MAC address (empty if not available)")
    user_hash = models.CharField(max_length=64, null=True, blank=True, db_index=True)

    # Access point identifier (SRS 6.1: ap_id) – raw value from RADIUS Called-Station-Id or Zeek metadata
    ap_identifier = models.CharField(max_length=100, blank=True, db_index=True,
                                     help_text="AP identifier (e.g., BSSID or Called-Station-Id)")
    # Optional link to enriched AccessPoint table
    ap = models.ForeignKey(
        AccessPoint,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='sessions',
        db_index=True
    )

    # Data provenance (client requirement)
    data_source = models.ForeignKey('collector.DataSource', on_delete=models.SET_NULL,
                                    null=True, blank=True, related_name='sessions')
    dataset_source = models.CharField(max_length=100, blank=True,
                                      help_text="Origin dataset, e.g., 'CIC-IDS-2017', 'LIVE_CAPTURE'")
    
    # Time boundaries
    start_time = models.DateTimeField(db_index=True)
    end_time = models.DateTimeField(null=True, blank=True)
    duration = models.FloatField(null=True, blank=True)
    
    # Connection records
    connections = models.ManyToManyField(ConnectionRecord, related_name='sessions', blank=True)
    connection_count = models.IntegerField(default=0)
    
    # Traffic statistics
    bytes_up = models.BigIntegerField(default=0)
    bytes_down = models.BigIntegerField(default=0)
    packets_up = models.BigIntegerField(default=0)
    packets_down = models.BigIntegerField(default=0)
    
    # Authentication/Access
    reauth_count = models.IntegerField(default=0)
    failed_attempts = models.IntegerField(default=0)
    
    # Label
    label = models.CharField(max_length=50, choices=Labels.choices, default=Labels.UNKNOWN, db_index=True)
    label_source = models.CharField(max_length=100, blank=True,
                                    help_text="Origin of label: analyst_review, automated, test, incident_log")
    label_confidence = models.FloatField(null=True, blank=True)
    labeled_at = models.DateTimeField(null=True, blank=True)
    labeled_by = models.ForeignKey('auth.User', on_delete=models.SET_NULL, null=True, blank=True,
                                   related_name='labeled_sessions')
    
    # Risk
    risk_score = models.FloatField(null=True, blank=True, db_index=True)

    metadata = models.JSONField(default=dict, blank=True)
    
    class Meta:
        db_table = 'sessions'
        ordering = ['-start_time']
        indexes = [
            models.Index(fields=['-start_time']),
            models.Index(fields=['device_hash', '-start_time']),
            models.Index(fields=['device_mac_hash', '-start_time']),
            models.Index(fields=['label', 'risk_score']),
            models.Index(fields=['ap', '-start_time']),
            models.Index(fields=['ap_identifier', '-start_time']),   # replaced invalid ap_id
            models.Index(fields=['data_source']),
        ]
        constraints = [
            models.CheckConstraint(check=models.Q(bytes_up__gte=0) & models.Q(bytes_down__gte=0) &
                                         models.Q(packets_up__gte=0) & models.Q(packets_down__gte=0),
                                   name='session_non_negative_counts'),
            models.CheckConstraint(check=models.Q(start_time__lte=models.F('end_time')) | models.Q(end_time__isnull=True),
                                   name='session_start_before_end'),
        ]
    
    def __str__(self):
        return self.session_id

    @property
    def total_bytes(self):
        return self.bytes_up + self.bytes_down

    @property
    def total_packets(self):
        return self.packets_up + self.packets_down



class SessionFeatures(UUIDModel, TimeStampedModel):
    """
    Extracted ML features from session data
    Implements FR-05 and FR-06: Feature extraction and preprocessing
    """
    
    session = models.OneToOneField(
        Session,
        on_delete=models.CASCADE,
        related_name='features'
    )
    
    # Temporal features
    duration_seconds = models.FloatField(default=0)
    time_of_day = models.IntegerField(default=0)  # Hour 0-23
    day_of_week = models.IntegerField(default=0)  # 0=Monday
    is_weekend = models.BooleanField(default=False)
    is_business_hours = models.BooleanField(default=False)
    
    # Volume features
    total_bytes = models.BigIntegerField(default=0)
    total_packets = models.BigIntegerField(default=0)
    bytes_per_second = models.FloatField(default=0)
    packets_per_second = models.FloatField(default=0)
    
    # Directionality
    upload_download_ratio = models.FloatField(default=0)
    packets_upload_ratio = models.FloatField(default=0)
    
    # Connection patterns
    unique_dest_ips = models.IntegerField(default=0)
    unique_dest_ports = models.IntegerField(default=0)
    unique_protocols = models.IntegerField(default=0)
    unique_services = models.IntegerField(default=0)
    
    # Protocol distribution
    tcp_count = models.IntegerField(default=0)
    udp_count = models.IntegerField(default=0)
    icmp_count = models.IntegerField(default=0)
    other_proto_count = models.IntegerField(default=0)
    tcp_ratio = models.FloatField(default=0)
    udp_ratio = models.FloatField(default=0)
    
    # Service distribution
    http_count = models.IntegerField(default=0)
    https_count = models.IntegerField(default=0)
    dns_count = models.IntegerField(default=0)
    ssh_count = models.IntegerField(default=0)
    other_service_count = models.IntegerField(default=0)
    
    # Connection state features
    successful_connections = models.IntegerField(default=0)
    failed_connections = models.IntegerField(default=0)
    rejected_connections = models.IntegerField(default=0)
    success_ratio = models.FloatField(default=0)
    
    # Behavioral features
    avg_packet_size = models.FloatField(default=0)
    std_packet_size = models.FloatField(default=0)
    avg_connection_duration = models.FloatField(default=0)
    std_connection_duration = models.FloatField(default=0)
    connection_rate = models.FloatField(default=0)
    
    # Port features
    uses_well_known_ports = models.BooleanField(default=False)
    uses_high_ports = models.BooleanField(default=False)
    port_diversity_score = models.FloatField(default=0)
    
    # Feature vector (for ML model)
    feature_vector = ArrayField(
        models.FloatField(),
        null=True,
        blank=True
    )
    feature_names = ArrayField(
        models.CharField(max_length=100),
        null=True,
        blank=True
    )
    
    # Processing metadata
    extractor_version = models.CharField(max_length=20, default='v1.0.0')
    extraction_timestamp = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        db_table = 'session_features'
        ordering = ['-created_at']
        verbose_name = 'Session Features'
        verbose_name_plural = 'Session Features'
    
    def __str__(self):
        return f"Features for {self.session.session_id}"


class FlowFeatures(UUIDModel, TimeStampedModel):
    """
    Flow-level features extracted from connection records
    Implements FR-05: Flow-level features
    """
    
    connection = models.OneToOneField(ConnectionRecord, on_delete=models.CASCADE, related_name='flow_features')
    session = models.ForeignKey(Session, on_delete=models.CASCADE, related_name='flows')
    
    # Basic flow info
    flow_id = models.CharField(max_length=100, unique=True, db_index=True)
    protocol = models.CharField(max_length=250)
    service = models.CharField(max_length=250, blank=True)

    # Port fields
    src_port = models.IntegerField(db_index=True)
    dst_port = models.IntegerField(db_index=True)
    
    # Volume
    bytes_total = models.BigIntegerField(default=0)
    packets_total = models.BigIntegerField(default=0)
    bytes_per_packet = models.FloatField(default=0)
    
    # Directionality
    direction = models.CharField(max_length=250, default='bidirectional')
    upload_ratio = models.FloatField(default=0)
    
    # Timing
    duration = models.FloatField(default=0)
    inter_arrival_time_mean = models.FloatField(null=True, blank=True)
    inter_arrival_time_std = models.FloatField(null=True, blank=True)
    inter_arrival_time_max = models.FloatField(null=True, blank=True)
    
    # Burstiness
    burst_count = models.IntegerField(default=0)
    burst_avg_bytes = models.FloatField(default=0)
    
    # Connection state
    state = models.CharField(max_length=250)
    is_established = models.BooleanField(default=False)
    is_rejected = models.BooleanField(default=False)
    
    # Feature vector
    feature_vector = ArrayField(
        models.FloatField(),
        null=True,
        blank=True
    )
    
    # Anomaly score (FR-13)
    anomaly_score = models.FloatField(null=True, blank=True, db_index=True)
    alert_flag = models.BooleanField(default=False, db_index=True)
    
    class Meta:
        db_table = 'flow_features'
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['anomaly_score', 'alert_flag']),
            models.Index(fields=['session', '-created_at']),
            models.Index(fields=['protocol', 'direction']),
            models.Index(fields=['src_port']),
            models.Index(fields=['dst_port']),
        ]
        constraints = [
            models.CheckConstraint(check=models.Q(bytes_total__gte=0) & models.Q(packets_total__gte=0) & models.Q(duration__gte=0),
                                   name='flow_non_negative'),
        ]
    
    def __str__(self):
        return f"Flow {self.flow_id}"