from django.db import models
from apps.core.models import UUIDModel, TimeStampedModel
import uuid


class DataSource(UUIDModel, TimeStampedModel):
    """
    Registered data sources (sensors/collectors)
    """
    
    class SourceTypes(models.TextChoices):
        ZEEK = 'ZEEK', 'Zeek Network Monitor'
        TCPDUMP = 'TCPDUMP', 'TCPDump'
        WIRESHARK = 'WIRESHARK', 'Wireshark'
        RADIUS = 'RADIUS', 'RADIUS Logs'
        CUSTOM = 'CUSTOM', 'Custom Source'
    
    name = models.CharField(max_length=200)
    source_type = models.CharField(
        max_length=20,
        choices=SourceTypes.choices,
        db_index=True
    )
    description = models.TextField(blank=True)
    api_key = models.CharField(max_length=100, unique=True, db_index=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    location = models.CharField(max_length=200, blank=True)
    is_active = models.BooleanField(default=True, db_index=True)
    last_seen = models.DateTimeField(null=True, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    
    class Meta:
        db_table = 'data_sources'
        ordering = ['name']
        verbose_name = 'Data Source'
        verbose_name_plural = 'Data Sources'
    
    def __str__(self):
        return f"{self.name} ({self.source_type})"


class RawLogFile(UUIDModel, TimeStampedModel):
    """
    Uploaded raw log files
    """
    
    class Status(models.TextChoices):
        UPLOADED = 'UPLOADED', 'Uploaded'
        QUEUED = 'QUEUED', 'Queued'
        PROCESSING = 'PROCESSING', 'Processing'
        PROCESSED = 'PROCESSED', 'Processed'
        FAILED = 'FAILED', 'Failed'
        ARCHIVED = 'ARCHIVED', 'Archived'
    
    data_source = models.ForeignKey(
        DataSource,
        on_delete=models.CASCADE,
        related_name='log_files'
    )
    file_name = models.CharField(max_length=255)
    file_path = models.FileField(upload_to='raw_logs/%Y/%m/%d/')
    file_size = models.BigIntegerField()
    file_hash = models.CharField(max_length=64, unique=True, db_index=True)
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.UPLOADED,
        db_index=True
    )
    processing_started_at = models.DateTimeField(null=True, blank=True)
    processing_completed_at = models.DateTimeField(null=True, blank=True)
    records_count = models.IntegerField(default=0)
    error_message = models.TextField(blank=True)
    retry_count = models.IntegerField(default=0)
    metadata = models.JSONField(default=dict, blank=True)
    
    class Meta:
        db_table = 'raw_log_files'
        ordering = ['-created_at']
        verbose_name = 'Raw Log File'
        verbose_name_plural = 'Raw Log Files'
        indexes = [
            models.Index(fields=['-created_at', 'status']),
            models.Index(fields=['data_source', '-created_at']),
        ]
    
    def __str__(self):
        return f"{self.file_name} - {self.status}"


class ConnectionRecord(UUIDModel, TimeStampedModel):
    """
    Individual connection records from Zeek conn.log
    """
    
    log_file = models.ForeignKey(
        RawLogFile,
        on_delete=models.CASCADE,
        related_name='connections'
    )
    
    ts = models.DecimalField(max_digits=20, decimal_places=6, db_index=True)
    uid = models.CharField(max_length=100, unique=True, db_index=True)
    
    orig_h_hash = models.CharField(max_length=64, db_index=True)
    resp_h_hash = models.CharField(max_length=64, db_index=True)
    orig_l2_addr_hash = models.CharField(max_length=64, blank=True, db_index=True)
    resp_l2_addr_hash = models.CharField(max_length=64, blank=True, db_index=True)
    
    orig_p = models.IntegerField()
    resp_p = models.IntegerField(db_index=True)
    proto = models.CharField(max_length=20, db_index=True)
    service = models.CharField(max_length=100, blank=True, db_index=True)
    
    duration = models.FloatField(null=True, blank=True)
    orig_bytes = models.BigIntegerField(default=0)
    resp_bytes = models.BigIntegerField(default=0)
    conn_state = models.CharField(max_length=50, db_index=True)
    
    local_orig = models.BooleanField(null=True, blank=True)
    local_resp = models.BooleanField(null=True, blank=True)
    missed_bytes = models.BigIntegerField(default=0)
    history = models.CharField(max_length=500, blank=True)
    
    orig_pkts = models.BigIntegerField(default=0)
    orig_ip_bytes = models.BigIntegerField(default=0)
    resp_pkts = models.BigIntegerField(default=0)
    resp_ip_bytes = models.BigIntegerField(default=0)
    tunnel_parents = models.JSONField(null=True, blank=True)
    
    raw_data = models.JSONField(default=dict, blank=True)
    
    class Meta:
        db_table = 'connection_records'
        ordering = ['-ts']
        verbose_name = 'Connection Record'
        verbose_name_plural = 'Connection Records'
        indexes = [
            models.Index(fields=['-ts']),
            models.Index(fields=['orig_h_hash', '-ts']),
            models.Index(fields=['resp_h_hash', '-ts']),
            models.Index(fields=['proto', 'service']),
            models.Index(fields=['log_file', '-ts']),
        ]
    
    def __str__(self):
        return f"{self.uid} - {self.proto}"


class RADIUSRecord(UUIDModel, TimeStampedModel):
    """
    RADIUS authentication/accounting records
    """
    
    class EventTypes(models.TextChoices):
        AUTH_ACCEPT = 'AUTH_ACCEPT', 'Authentication Accept'
        AUTH_REJECT = 'AUTH_REJECT', 'Authentication Reject'
        ACCT_START = 'ACCT_START', 'Accounting Start'
        ACCT_STOP = 'ACCT_STOP', 'Accounting Stop'
        ACCT_UPDATE = 'ACCT_UPDATE', 'Accounting Update'
    
    log_file = models.ForeignKey(
        RawLogFile,
        on_delete=models.CASCADE,
        related_name='radius_records',
        null=True, blank=True
    )
    
    timestamp = models.DateTimeField(db_index=True)
    event_type = models.CharField(max_length=20, choices=EventTypes.choices, db_index=True)
    
    user_hash = models.CharField(max_length=64, db_index=True)
    mac_hash = models.CharField(max_length=64, db_index=True)
    
    nas_ip = models.GenericIPAddressField(null=True, blank=True)
    nas_port = models.IntegerField(null=True, blank=True)
    nas_port_type = models.CharField(max_length=50, blank=True)
    called_station_id = models.CharField(max_length=100, blank=True)
    
    acct_session_id = models.CharField(max_length=100, blank=True, db_index=True)
    session_time = models.IntegerField(default=0)
    input_octets = models.BigIntegerField(default=0)
    output_octets = models.BigIntegerField(default=0)
    input_packets = models.BigIntegerField(default=0)
    output_packets = models.BigIntegerField(default=0)
    terminate_cause = models.CharField(max_length=100, blank=True)
    reply_message = models.CharField(max_length=255, blank=True)
    
    class Meta:
        db_table = 'radius_records'
        ordering = ['-timestamp']
        verbose_name = 'RADIUS Record'
        verbose_name_plural = 'RADIUS Records'
        indexes = [
            models.Index(fields=['-timestamp', 'event_type']),
            models.Index(fields=['user_hash', '-timestamp']),
            models.Index(fields=['mac_hash', '-timestamp']),
            models.Index(fields=['acct_session_id']),
        ]
    
    def __str__(self):
        return f"{self.event_type} - {self.timestamp}"


# =============================================================================
# New models for other Zeek logs
# =============================================================================

class DNSRecord(UUIDModel, TimeStampedModel):
    """
    DNS query/response records from Zeek dns.log
    """
    log_file = models.ForeignKey(RawLogFile, on_delete=models.CASCADE, related_name='dns_records')
    
    ts = models.DecimalField(max_digits=20, decimal_places=6, db_index=True)
    uid = models.CharField(max_length=100, db_index=True)
    orig_h_hash = models.CharField(max_length=64, db_index=True)
    resp_h_hash = models.CharField(max_length=64, db_index=True)
    proto = models.CharField(max_length=20, blank=True)
    
    query_hash = models.CharField(max_length=64, db_index=True, help_text="Hashed domain name")
    qclass = models.IntegerField(null=True, blank=True)
    qtype = models.IntegerField(null=True, blank=True)
    qtype_name = models.CharField(max_length=50, blank=True)
    rcode = models.IntegerField(null=True, blank=True)
    rcode_name = models.CharField(max_length=50, blank=True)
    answers = models.JSONField(default=list, help_text="List of hashed answer values")
    TTLs = models.JSONField(default=list, blank=True)
    rejected = models.BooleanField(default=False)
    
    class Meta:
        db_table = 'dns_records'
        ordering = ['-ts']
        indexes = [
            models.Index(fields=['-ts']),
            models.Index(fields=['orig_h_hash', '-ts']),
            models.Index(fields=['query_hash', '-ts']),
            models.Index(fields=['log_file', '-ts']),
        ]
    
    def __str__(self):
        return f"DNS {self.uid} - {self.qtype_name}"


class HTTPRecord(UUIDModel, TimeStampedModel):
    """
    HTTP transaction records from Zeek http.log
    """
    log_file = models.ForeignKey(RawLogFile, on_delete=models.CASCADE, related_name='http_records')
    
    ts = models.DecimalField(max_digits=20, decimal_places=6, db_index=True)
    uid = models.CharField(max_length=100, db_index=True)
    orig_h_hash = models.CharField(max_length=64, db_index=True)
    resp_h_hash = models.CharField(max_length=64, db_index=True)
    
    method = models.CharField(max_length=20, blank=True)
    host_hash = models.CharField(max_length=64, db_index=True, help_text="Hashed hostname")
    uri = models.CharField(max_length=2000, blank=True)
    user_agent = models.CharField(max_length=500, blank=True)
    status_code = models.CharField(max_length=10, blank=True)
    referrer = models.CharField(max_length=255, blank=True)
    version = models.CharField(max_length=20, blank=True)
    request_body_len = models.BigIntegerField(default=0)
    response_body_len = models.BigIntegerField(default=0)
    
    class Meta:
        db_table = 'http_records'
        ordering = ['-ts']
        indexes = [
            models.Index(fields=['-ts']),
            models.Index(fields=['orig_h_hash', '-ts']),
            models.Index(fields=['host_hash', '-ts']),
            models.Index(fields=['log_file', '-ts']),
            models.Index(fields=['method', 'status_code']),
        ]
    
    def __str__(self):
        return f"HTTP {self.method} {self.status_code} - {self.uid}"


class SSLRecord(UUIDModel, TimeStampedModel):
    """
    SSL/TLS handshake records from Zeek ssl.log
    """
    log_file = models.ForeignKey(RawLogFile, on_delete=models.CASCADE, related_name='ssl_records')
    
    ts = models.DecimalField(max_digits=20, decimal_places=6, db_index=True)
    uid = models.CharField(max_length=100, db_index=True)
    orig_h_hash = models.CharField(max_length=64, db_index=True)
    resp_h_hash = models.CharField(max_length=64, db_index=True)
    
    server_name_hash = models.CharField(max_length=64, db_index=True, blank=True, help_text="Hashed SNI")
    issuer = models.CharField(max_length=500, blank=True)
    subject = models.CharField(max_length=500, blank=True)
    version = models.CharField(max_length=20, blank=True)
    cipher = models.CharField(max_length=100, blank=True)
    certificate_chain = models.JSONField(default=list, blank=True)
    validation_status = models.CharField(max_length=50, blank=True)
    
    class Meta:
        db_table = 'ssl_records'
        ordering = ['-ts']
        indexes = [
            models.Index(fields=['-ts']),
            models.Index(fields=['orig_h_hash', '-ts']),
            models.Index(fields=['server_name_hash', '-ts']),
            models.Index(fields=['log_file', '-ts']),
        ]
    
    def __str__(self):
        return f"SSL {self.uid} - {self.server_name_hash[:16]}"


class NoticeRecord(UUIDModel, TimeStampedModel):
    """
    Zeek notice.log alerts (built‑in detection)
    """
    log_file = models.ForeignKey(RawLogFile, on_delete=models.CASCADE, related_name='notice_records')
    
    ts = models.DecimalField(max_digits=20, decimal_places=6, db_index=True)
    uid = models.CharField(max_length=100, blank=True, db_index=True)
    note = models.CharField(max_length=200, db_index=True)
    msg = models.CharField(max_length=500, blank=True)
    sub = models.CharField(max_length=200, blank=True)
    src_hash = models.CharField(max_length=64, db_index=True, blank=True)
    dst_hash = models.CharField(max_length=64, db_index=True, blank=True)
    p = models.IntegerField(null=True, blank=True)
    peer_descr = models.CharField(max_length=255, blank=True)
    actions = models.JSONField(default=list, blank=True)
    suppress_for = models.IntegerField(default=0)
    dropped = models.BooleanField(default=False)
    
    class Meta:
        db_table = 'notice_records'
        ordering = ['-ts']
        indexes = [
            models.Index(fields=['-ts']),
            models.Index(fields=['note', '-ts']),
            models.Index(fields=['src_hash', '-ts']),
            models.Index(fields=['dst_hash', '-ts']),
            models.Index(fields=['log_file', '-ts']),
        ]
    
    def __str__(self):
        return f"{self.note} - {self.src_hash[:16]}"


class WeirdRecord(UUIDModel, TimeStampedModel):
    """
    Zeek weird.log (unusual protocol anomalies)
    """
    log_file = models.ForeignKey(RawLogFile, on_delete=models.CASCADE, related_name='weird_records')
    
    ts = models.DecimalField(max_digits=20, decimal_places=6, db_index=True)
    uid = models.CharField(max_length=100, blank=True, db_index=True)
    orig_h_hash = models.CharField(max_length=64, db_index=True, blank=True)
    resp_h_hash = models.CharField(max_length=64, db_index=True, blank=True)
    name = models.CharField(max_length=200, db_index=True)
    addl = models.CharField(max_length=500, blank=True)
    peer = models.CharField(max_length=100, blank=True)
    
    class Meta:
        db_table = 'weird_records'
        ordering = ['-ts']
        indexes = [
            models.Index(fields=['-ts']),
            models.Index(fields=['name', '-ts']),
            models.Index(fields=['orig_h_hash', '-ts']),
            models.Index(fields=['log_file', '-ts']),
        ]
    
    def __str__(self):
        return f"{self.name} - {self.orig_h_hash[:16]}"


class DHCPRecord(UUIDModel, TimeStampedModel):
    """
    DHCP lease/assignment records from Zeek dhcp.log
    """
    log_file = models.ForeignKey(RawLogFile, on_delete=models.CASCADE, related_name='dhcp_records')
    
    ts = models.DecimalField(max_digits=20, decimal_places=6, db_index=True)
    uid = models.CharField(max_length=100, blank=True, db_index=True)
    orig_h_hash = models.CharField(max_length=64, db_index=True, blank=True)
    resp_h_hash = models.CharField(max_length=64, db_index=True, blank=True)
    
    mac_hash = models.CharField(max_length=64, db_index=True, help_text="Hashed client MAC")
    assigned_ip_hash = models.CharField(max_length=64, db_index=True, blank=True, help_text="Hashed assigned IP")
    lease_time = models.IntegerField(default=0)
    msg_type = models.CharField(max_length=50, blank=True)
    requested_addr = models.CharField(max_length=50, blank=True)
    
    class Meta:
        db_table = 'dhcp_records'
        ordering = ['-ts']
        indexes = [
            models.Index(fields=['-ts']),
            models.Index(fields=['mac_hash', '-ts']),
            models.Index(fields=['assigned_ip_hash', '-ts']),
            models.Index(fields=['log_file', '-ts']),
        ]
    
    def __str__(self):
        return f"DHCP {self.mac_hash[:16]} -> {self.assigned_ip_hash[:16]}"