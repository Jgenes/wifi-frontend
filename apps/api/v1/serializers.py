from rest_framework import serializers
from django.contrib.auth.models import User
from apps.collector.models import DataSource, RawLogFile, ConnectionRecord
from apps.analysis.models import Session, SessionFeatures, FlowFeatures
from apps.detection.models import Alert, AlertHistory, MLModel, DetectionResult


class UserSerializer(serializers.ModelSerializer):
    """Serializer for User model"""
    
    class Meta:
        model = User
        fields = ['id', 'username', 'email', 'first_name', 'last_name', 'is_active']
        read_only_fields = ['id']


class DataSourceSerializer(serializers.ModelSerializer):
    """Serializer for DataSource model"""
    
    class Meta:
        model = DataSource
        fields = [
            'id', 'name', 'source_type', 'description', 'ip_address',
            'location', 'is_active', 'last_seen', 'created_at'
        ]
        read_only_fields = ['id', 'api_key', 'last_seen', 'created_at']


class DataSourceCreateSerializer(serializers.ModelSerializer):
    """Serializer for creating DataSource with API key generation"""
    
    class Meta:
        model = DataSource
        fields = [
            'id', 'name', 'source_type', 'description', 'ip_address',
            'location', 'api_key'
        ]
        read_only_fields = ['id', 'api_key']
    
    def create(self, validated_data):
        import secrets
        validated_data['api_key'] = secrets.token_urlsafe(32)
        return super().create(validated_data)


class RawLogFileSerializer(serializers.ModelSerializer):
    """Serializer for RawLogFile model"""
    data_source_name = serializers.CharField(source='data_source.name', read_only=True)
    
    class Meta:
        model = RawLogFile
        fields = [
            'id', 'data_source', 'data_source_name', 'file_name', 'file_size',
            'file_hash', 'status', 'records_count', 'processing_started_at',
            'processing_completed_at', 'error_message', 'created_at'
        ]
        read_only_fields = [
            'id', 'file_hash', 'status', 'records_count',
            'processing_started_at', 'processing_completed_at', 'created_at'
        ]


class ConnectionRecordSerializer(serializers.ModelSerializer):
    """Serializer for ConnectionRecord model"""
    
    class Meta:
        model = ConnectionRecord
        fields = [
            'id', 'uid', 'ts', 'orig_h_hash', 'resp_h_hash',
            'orig_p', 'resp_p', 'proto', 'service', 'duration',
            'orig_bytes', 'resp_bytes', 'conn_state', 'orig_pkts', 'resp_pkts',
            'created_at'
        ]
        read_only_fields = ['id', 'created_at']


class SessionFeaturesSerializer(serializers.ModelSerializer):
    """Serializer for SessionFeatures model"""
    
    class Meta:
        model = SessionFeatures
        fields = [
            'id', 'duration_seconds', 'time_of_day', 'day_of_week',
            'total_bytes', 'total_packets', 'bytes_per_second', 'packets_per_second',
            'upload_download_ratio', 'packets_upload_ratio',
            'unique_dest_ips', 'unique_dest_ports', 'unique_protocols', 'unique_services',
            'tcp_count', 'udp_count', 'icmp_count', 'other_proto_count',
            'http_count', 'https_count', 'dns_count', 'ssh_count',
            'successful_connections', 'failed_connections', 'rejected_connections',
            'avg_packet_size', 'std_packet_size', 'connection_rate',
            'extractor_version', 'created_at'
        ]
        read_only_fields = ['id', 'created_at']


class SessionListSerializer(serializers.ModelSerializer):
    """Lightweight serializer for session list view"""
    
    class Meta:
        model = Session
        fields = [
            'id', 'session_id', 'device_hash', 'ap_id',
            'start_time', 'end_time', 'duration',
            'connection_count', 'bytes_up', 'bytes_down',
            'risk_score', 'label', 'created_at'
        ]


class SessionDetailSerializer(serializers.ModelSerializer):
    """Detailed serializer for single session view"""
    features = SessionFeaturesSerializer(read_only=True)
    detection_results_count = serializers.SerializerMethodField()
    alerts_count = serializers.SerializerMethodField()
    
    class Meta:
        model = Session
        fields = [
            'id', 'session_id', 'device_hash', 'user_hash', 'ap_id',
            'start_time', 'end_time', 'duration',
            'connection_count', 'bytes_up', 'bytes_down', 'packets_up', 'packets_down',
            'reauth_count', 'failed_attempts',
            'risk_score', 'label', 'label_source', 'label_confidence',
            'features', 'detection_results_count', 'alerts_count',
            'created_at', 'updated_at'
        ]
    
    def get_detection_results_count(self, obj):
        return obj.detection_results.count()
    
    def get_alerts_count(self, obj):
        return obj.alerts.count()


class FlowFeaturesSerializer(serializers.ModelSerializer):
    """Serializer for FlowFeatures model"""
    session_id = serializers.CharField(source='session.session_id', read_only=True)
    
    class Meta:
        model = FlowFeatures
        fields = [
            'id', 'flow_id', 'session_id', 'protocol', 'service',
            'bytes', 'packets', 'direction', 'duration',
            'inter_arrival_time_mean', 'inter_arrival_time_std',
            'burst_count', 'burst_avg_bytes', 'state',
            'anomaly_score', 'alert_flag', 'created_at'
        ]
        read_only_fields = ['id', 'created_at']


class AlertHistorySerializer(serializers.ModelSerializer):
    """Serializer for AlertHistory model"""
    user_name = serializers.CharField(source='user.username', read_only=True)
    
    class Meta:
        model = AlertHistory
        fields = [
            'id', 'action', 'user_name', 'old_value', 'new_value',
            'comment', 'created_at'
        ]


class AlertListSerializer(serializers.ModelSerializer):
    """Lightweight serializer for alert list view"""
    session_id = serializers.CharField(source='session.session_id', read_only=True)
    assigned_to_name = serializers.CharField(source='assigned_to.username', read_only=True)
    
    class Meta:
        model = Alert
        fields = [
            'id', 'alert_id', 'title', 'severity', 'status',
            'risk_score', 'session_id', 'assigned_to_name',
            'created_at', 'acknowledged_at', 'resolved_at'
        ]


class AlertDetailSerializer(serializers.ModelSerializer):
    """Detailed serializer for single alert view"""
    session = SessionListSerializer(read_only=True)
    flow = FlowFeaturesSerializer(read_only=True)
    assigned_to = UserSerializer(read_only=True)
    history = AlertHistorySerializer(many=True, read_only=True)
    
    class Meta:
        model = Alert
        fields = [
            'id', 'alert_id', 'title', 'description', 'severity', 'status',
            'risk_score', 'indicator_summary', 'affected_assets',
            'model_version', 'feature_set',
            'session', 'flow', 'assigned_to',
            'investigation_notes', 'resolution_notes',
            'history',
            'created_at', 'acknowledged_at', 'resolved_at', 'updated_at'
        ]


class AlertUpdateSerializer(serializers.ModelSerializer):
    """Serializer for updating alert status and notes"""
    
    class Meta:
        model = Alert
        fields = ['status', 'assigned_to', 'investigation_notes', 'resolution_notes']
    
    def validate_status(self, value):
        valid_statuses = ['NEW', 'ACKNOWLEDGED', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE', 'CLOSED']
        if value not in valid_statuses:
            raise serializers.ValidationError(f"Invalid status. Must be one of: {valid_statuses}")
        return value


class MLModelSerializer(serializers.ModelSerializer):
    """Serializer for MLModel model"""
    
    class Meta:
        model = MLModel
        fields = [
            'id', 'name', 'version', 'model_type', 'description',
            'accuracy', 'precision', 'recall', 'f1_score', 'auc_roc',
            'training_samples', 'feature_names', 'hyperparameters',
            'status', 'is_default', 'training_completed_at', 'created_at'
        ]
        read_only_fields = ['id', 'created_at']


class DetectionResultSerializer(serializers.ModelSerializer):
    """Serializer for DetectionResult model"""
    model_name = serializers.CharField(source='model.name', read_only=True)
    model_version = serializers.CharField(source='model.version', read_only=True)
    
    class Meta:
        model = DetectionResult
        fields = [
            'id', 'model_name', 'model_version',
            'anomaly_score', 'risk_score', 'confidence',
            'prediction', 'predicted_class', 'top_features',
            'inference_time_ms', 'batch_id', 'created_at'
        ]


class LogUploadSerializer(serializers.Serializer):
    """Serializer for log file upload"""
    file = serializers.FileField()
    source_type = serializers.ChoiceField(choices=['ZEEK', 'TCPDUMP', 'WIRESHARK', 'RADIUS'])
    description = serializers.CharField(required=False, allow_blank=True)
    
    def validate_file(self, value):
        # Check file size
        max_size = 100 * 1024 * 1024  # 100MB
        if value.size > max_size:
            raise serializers.ValidationError(f"File too large. Maximum size is {max_size / 1024 / 1024}MB")
        
        # Check file extension
        allowed_extensions = ['.log', '.json', '.csv']
        ext = '.' + value.name.split('.')[-1].lower() if '.' in value.name else ''
        if ext not in allowed_extensions:
            raise serializers.ValidationError(f"Invalid file type. Allowed: {allowed_extensions}")
        
        return value


class DashboardStatsSerializer(serializers.Serializer):
    """Serializer for dashboard statistics"""
    total_sessions = serializers.IntegerField()
    total_flows = serializers.IntegerField()
    total_alerts = serializers.IntegerField()
    open_alerts = serializers.IntegerField()
    critical_alerts = serializers.IntegerField()
    high_alerts = serializers.IntegerField()
    sessions_today = serializers.IntegerField()
    alerts_today = serializers.IntegerField()
    average_risk_score = serializers.FloatField()
    model_accuracy = serializers.FloatField()


class DataExportSerializer(serializers.Serializer):
    """Serializer for data export requests"""
    export_type = serializers.ChoiceField(choices=['sessions', 'flows', 'alerts'])
    format = serializers.ChoiceField(choices=['csv', 'json'])
    start_date = serializers.DateTimeField(required=False)
    end_date = serializers.DateTimeField(required=False)
    include_features = serializers.BooleanField(default=True)
    anonymize = serializers.BooleanField(default=True)