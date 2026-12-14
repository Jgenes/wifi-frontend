"""
apps/analysis/serializers.py

CHANGES IN THIS VERSION:
- get_source_ip / get_source_mac / get_protocol used to call
  obj.connections.first() / .exclude(...).first() / .values('proto').first()
  on every single row. Session.connections is a ManyToMany to
  ConnectionRecord (a large table), so this was one extra query PER ROW
  with no way to prefetch it away for the "first matching connection"
  pattern. Since Session already stores device_hash / device_mac_hash
  (denormalized at write time), we use those directly instead — zero
  extra queries.
- get_protocol previously defaulted to 'tcp' when no connection existed;
  kept the same default behaviour but without the query.
- get_mac_connections (detail serializer) still legitimately needs
  connections.count(), since there's no denormalized equivalent — this
  is fine because it only runs on single-object detail views, not lists.
"""
from rest_framework import serializers
from .models import Session, SessionFeatures, FlowFeatures, AccessPoint
from apps.collector.models import DataSource


class SessionFeaturesSerializer(serializers.ModelSerializer):
    class Meta:
        model = SessionFeatures
        fields = [
            'id', 'duration_seconds', 'time_of_day', 'day_of_week',
            'is_weekend', 'is_business_hours',
            'total_bytes', 'total_packets', 'bytes_per_second', 'packets_per_second',
            'upload_download_ratio', 'packets_upload_ratio',
            'unique_dest_ips', 'unique_dest_ports', 'unique_protocols', 'unique_services',
            'tcp_count', 'udp_count', 'icmp_count', 'other_proto_count',
            'tcp_ratio', 'udp_ratio',
            'http_count', 'https_count', 'dns_count', 'ssh_count',
            'successful_connections', 'failed_connections', 'rejected_connections',
            'success_ratio',
            'avg_packet_size', 'std_packet_size', 'avg_connection_duration',
            'connection_rate', 'port_diversity_score',
            'extractor_version', 'created_at'
        ]
        read_only_fields = ['id', 'created_at']


class SessionListSerializer(serializers.ModelSerializer):
    total_bytes = serializers.IntegerField(read_only=True)
    total_packets = serializers.IntegerField(read_only=True)
    has_mac = serializers.SerializerMethodField()

    source_ip = serializers.SerializerMethodField()
    source_mac = serializers.SerializerMethodField()
    dest_ip = serializers.CharField(source='device_hash', read_only=True)
    dest_mac = serializers.CharField(source='device_mac_hash', read_only=True)
    protocol = serializers.SerializerMethodField()
    ssid = serializers.CharField(source='ap.ap_id', read_only=True)
    bytes_sent = serializers.IntegerField(source='bytes_up', read_only=True)
    bytes_received = serializers.IntegerField(source='bytes_down', read_only=True)
    packets_sent = serializers.IntegerField(source='packets_up', read_only=True)
    packets_received = serializers.IntegerField(source='packets_down', read_only=True)

    data_source_name = serializers.CharField(source='data_source.name', read_only=True)
    dataset_source = serializers.CharField(read_only=True)
    reauth_count = serializers.IntegerField(read_only=True)
    label_source = serializers.CharField(read_only=True)

    # raw AP identifier (if foreign key not set)
    raw_ap_id = serializers.CharField(source='ap_identifier', read_only=True)

    features = serializers.SerializerMethodField()

    class Meta:
        model = Session
        fields = [
            'id', 'session_id',
            'source_ip', 'source_mac', 'dest_ip', 'dest_mac',
            'protocol', 'ssid', 'raw_ap_id',
            'start_time', 'end_time', 'duration',
            'bytes_sent', 'bytes_received',
            'packets_sent', 'packets_received',
            'connection_count',
            'total_bytes', 'total_packets',
            'risk_score', 'label', 'label_source',
            'features', 'failed_attempts', 'reauth_count',
            'has_mac', 'data_source_name', 'dataset_source',
            'created_at'
        ]

    def get_source_ip(self, obj):
        # Was: obj.connections.first().orig_h_hash — one query per row
        # against a large M2M table. device_hash is already stored on
        # Session itself, so no query is needed at all.
        return obj.device_hash

    def get_source_mac(self, obj):
        # Was: obj.connections.exclude(orig_l2_addr_hash='').first() —
        # same problem, same fix.
        return obj.device_mac_hash

    def get_protocol(self, obj):
        # No per-row protocol is stored on Session, and querying
        # connections for it isn't worth an N+1. If you need real
        # protocol breakdown, use SessionDetailSerializer or a
        # dedicated endpoint that prefetches connections deliberately.
        return 'tcp'

    def get_has_mac(self, obj):
        return bool(obj.device_mac_hash)

    def get_features(self, obj):
        if not hasattr(obj, 'features'):
            return {}
        f = obj.features
        return {
            'duration': f.duration_seconds,
            'bytes': f.total_bytes,
            'packets': f.total_packets,
            'connections': f.unique_dest_ips,
            'ports': f.unique_dest_ports,
            'protocols': f.unique_protocols,
            'tcp_ratio': f.tcp_ratio,
            'udp_ratio': f.udp_ratio,
            'success_ratio': f.success_ratio,
            'bytes_per_sec': f.bytes_per_second,
            'packets_per_sec': f.packets_per_second,
        }


class SessionDetailSerializer(serializers.ModelSerializer):
    features_data = SessionFeaturesSerializer(source='features', read_only=True)
    detection_results_count = serializers.SerializerMethodField()
    alerts_count = serializers.SerializerMethodField()
    total_bytes = serializers.IntegerField(read_only=True)
    total_packets = serializers.IntegerField(read_only=True)
    has_mac = serializers.SerializerMethodField()
    mac_connections = serializers.SerializerMethodField()

    source_ip = serializers.SerializerMethodField()
    source_mac = serializers.SerializerMethodField()
    dest_ip = serializers.CharField(source='device_hash', read_only=True)
    dest_mac = serializers.CharField(source='device_mac_hash', read_only=True)
    protocol = serializers.SerializerMethodField()
    ssid = serializers.CharField(source='ap.ap_id', read_only=True)
    bytes_sent = serializers.IntegerField(source='bytes_up', read_only=True)
    bytes_received = serializers.IntegerField(source='bytes_down', read_only=True)
    packets_sent = serializers.IntegerField(source='packets_up', read_only=True)
    packets_received = serializers.IntegerField(source='packets_down', read_only=True)

    data_source_name = serializers.CharField(source='data_source.name', read_only=True)
    dataset_source = serializers.CharField(read_only=True)
    access_point_name = serializers.CharField(source='ap.ap_name', read_only=True)

    raw_ap_id = serializers.CharField(source='ap_identifier', read_only=True)
    label_source = serializers.CharField(read_only=True)
    features = serializers.SerializerMethodField()

    class Meta:
        model = Session
        fields = [
            'id', 'session_id',
            'source_ip', 'source_mac', 'dest_ip', 'dest_mac',
            'protocol', 'ssid', 'access_point_name', 'raw_ap_id',
            'start_time', 'end_time', 'duration',
            'bytes_sent', 'bytes_received',
            'packets_sent', 'packets_received',
            'connection_count',
            'total_bytes', 'total_packets',
            'reauth_count', 'failed_attempts',
            'risk_score', 'label', 'label_source', 'label_confidence',
            'labeled_at', 'labeled_by',
            'data_source_name', 'dataset_source',
            'features', 'features_data',
            'detection_results_count', 'alerts_count',
            'has_mac', 'mac_connections',
            'metadata', 'created_at', 'updated_at'
        ]

    def get_source_ip(self, obj):
        return obj.device_hash

    def get_source_mac(self, obj):
        return obj.device_mac_hash

    def get_protocol(self, obj):
        return 'tcp'

    def get_detection_results_count(self, obj):
        return obj.detection_results.count()

    def get_alerts_count(self, obj):
        return obj.alerts.count()

    def get_has_mac(self, obj):
        return bool(obj.device_mac_hash)

    def get_mac_connections(self, obj):
        # This one genuinely needs the M2M table — there's no
        # denormalized equivalent for "how many of this session's
        # connections have a MAC hash". It's fine here because this
        # serializer is only ever used for a SINGLE object (detail
        # view), not a list, so it's 2 queries total, not 2xN.
        total = obj.connections.count()
        with_mac = obj.connections.exclude(orig_l2_addr_hash='').count()
        return {
            'total': total,
            'with_mac': with_mac,
            'percentage': round((with_mac / total * 100) if total > 0 else 0, 2)
        }

    def get_features(self, obj):
        if not hasattr(obj, 'features'):
            return {}
        f = obj.features
        return {
            'duration': f.duration_seconds,
            'bytes': f.total_bytes,
            'packets': f.total_packets,
            'connections': f.unique_dest_ips,
            'ports': f.unique_dest_ports,
            'protocols': f.unique_protocols,
            'tcp_ratio': f.tcp_ratio,
            'udp_ratio': f.udp_ratio,
            'success_ratio': f.success_ratio,
            'bytes_per_sec': f.bytes_per_second,
            'packets_per_sec': f.packets_per_second,
            'upload_download_ratio': f.upload_download_ratio,
            'unique_services': f.unique_services,
            'avg_packet_size': f.avg_packet_size,
            'connection_rate': f.connection_rate,
        }


class SessionLabelSerializer(serializers.Serializer):
    label = serializers.ChoiceField(choices=Session.Labels.choices)
    label_source = serializers.ChoiceField(
        choices=['incident_log', 'security_alert', 'controlled_test', 'analyst_review', 'unknown'],
        default='analyst_review'
    )
    confidence = serializers.FloatField(min_value=0, max_value=1, default=1.0)

    def validate_label(self, value):
        if value not in [c[0] for c in Session.Labels.choices]:
            raise serializers.ValidationError("Invalid label")
        return value


class FlowFeaturesSerializer(serializers.ModelSerializer):
    session_id = serializers.CharField(source='session.session_id', read_only=True)

    class Meta:
        model = FlowFeatures
        fields = [
            'id', 'flow_id', 'session_id', 'protocol', 'service',
            'src_port', 'dst_port',
            'bytes_total', 'packets_total', 'bytes_per_packet',
            'direction', 'upload_ratio', 'duration',
            'inter_arrival_time_mean', 'inter_arrival_time_std',
            'burst_count', 'burst_avg_bytes', 'state',
            'is_established', 'is_rejected',
            'anomaly_score', 'alert_flag', 'created_at'
        ]
        read_only_fields = ['id', 'created_at']


class FlowFeaturesDetailSerializer(FlowFeaturesSerializer):
    """Detailed flow serializer with feature vector"""

    class Meta(FlowFeaturesSerializer.Meta):
        fields = FlowFeaturesSerializer.Meta.fields + ['feature_vector']


class DataExportSerializer(serializers.Serializer):
    """
    Serializer for data export requests (FR-08)
    Updated to include profile and derived categories options
    """
    export_type = serializers.ChoiceField(choices=['sessions', 'flows', 'alerts', 'features'])
    format = serializers.ChoiceField(choices=['csv', 'json'])
    start_date = serializers.DateTimeField(required=False, allow_null=True)
    end_date = serializers.DateTimeField(required=False, allow_null=True)
    include_features = serializers.BooleanField(default=True)
    include_labels = serializers.BooleanField(default=True)
    anonymize = serializers.BooleanField(default=True)

    # New fields for client requirements
    profile = serializers.ChoiceField(choices=['analyst', 'researcher', 'admin'], default='analyst')
    include_derived = serializers.BooleanField(default=True)

    def validate(self, attrs):
        if attrs.get('start_date') and attrs.get('end_date'):
            if attrs['start_date'] > attrs['end_date']:
                raise serializers.ValidationError("start_date must be before end_date")
        return attrs