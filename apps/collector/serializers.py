from rest_framework import serializers
from django.conf import settings
from .models import (
    DataSource, RawLogFile, ConnectionRecord, RADIUSRecord,
    DNSRecord, HTTPRecord, SSLRecord, NoticeRecord, WeirdRecord, DHCPRecord
)


# -----------------------------------------------------------------------------
# Helper function for Zeek timestamp conversion
# -----------------------------------------------------------------------------
def zeek_timestamp_to_iso(ts):
    """Convert Zeek decimal timestamp to ISO format string"""
    from datetime import datetime
    return datetime.fromtimestamp(float(ts)).isoformat()


# -----------------------------------------------------------------------------
# Existing serializers (DataSource, RawLogFile, ConnectionRecord, RADIUSRecord)
# -----------------------------------------------------------------------------
class DataSourceSerializer(serializers.ModelSerializer):
    files_count = serializers.SerializerMethodField()
    
    class Meta:
        model = DataSource
        fields = [
            'id', 'name', 'source_type', 'description', 'ip_address',
            'location', 'is_active', 'last_seen', 'files_count',
            'created_at', 'updated_at'
        ]
        read_only_fields = ['id', 'api_key', 'last_seen', 'created_at', 'updated_at']
    
    def get_files_count(self, obj):
        return obj.log_files.count()


class DataSourceCreateSerializer(serializers.ModelSerializer):
    class Meta:
        model = DataSource
        fields = ['id', 'name', 'source_type', 'description', 'ip_address', 'location']
        read_only_fields = ['id']
    
    def create(self, validated_data):
        import secrets
        validated_data['api_key'] = secrets.token_urlsafe(32)
        return super().create(validated_data)


class DataSourceDetailSerializer(DataSourceSerializer):
    api_key = serializers.CharField(read_only=True)
    
    class Meta(DataSourceSerializer.Meta):
        fields = DataSourceSerializer.Meta.fields + ['api_key']


class RawLogFileSerializer(serializers.ModelSerializer):
    data_source_name = serializers.CharField(source='data_source.name', read_only=True)
    file_size_display = serializers.SerializerMethodField()
    
    class Meta:
        model = RawLogFile
        fields = [
            'id', 'data_source', 'data_source_name', 'file_name', 'file_size',
            'file_size_display', 'file_hash', 'status', 'records_count',
            'processing_started_at', 'processing_completed_at',
            'error_message', 'retry_count', 'created_at'
        ]
        read_only_fields = [
            'id', 'file_hash', 'status', 'records_count',
            'processing_started_at', 'processing_completed_at', 'created_at'
        ]
    
    def get_file_size_display(self, obj):
        from apps.core.utils import format_file_size
        return format_file_size(obj.file_size)


class ConnectionRecordSerializer(serializers.ModelSerializer):
    timestamp = serializers.SerializerMethodField()
    total_bytes = serializers.SerializerMethodField()
    total_packets = serializers.SerializerMethodField()
    has_mac_data = serializers.SerializerMethodField()
    
    class Meta:
        model = ConnectionRecord
        fields = [
            'id', 'uid', 'ts', 'timestamp', 'orig_h_hash', 'resp_h_hash',
            'orig_l2_addr_hash', 'has_mac_data', 'resp_l2_addr_hash',
            'orig_p', 'resp_p', 'proto', 'service', 'duration',
            'orig_bytes', 'resp_bytes', 'total_bytes',
            'conn_state', 'orig_pkts', 'resp_pkts', 'total_packets',
            'history', 'created_at'
        ]
        read_only_fields = ['id', 'created_at']
    
    def get_timestamp(self, obj):
        return zeek_timestamp_to_iso(obj.ts)
    
    def get_total_bytes(self, obj):
        return (obj.orig_bytes or 0) + (obj.resp_bytes or 0)
    
    def get_total_packets(self, obj):
        return (obj.orig_pkts or 0) + (obj.resp_pkts or 0)
    
    def get_has_mac_data(self, obj):
        return bool(obj.orig_l2_addr_hash or obj.resp_l2_addr_hash)


class ConnectionRecordDetailSerializer(ConnectionRecordSerializer):
    class Meta(ConnectionRecordSerializer.Meta):
        fields = ConnectionRecordSerializer.Meta.fields + ['raw_data']


class RADIUSRecordSerializer(serializers.ModelSerializer):
    class Meta:
        model = RADIUSRecord
        fields = [
            'id', 'timestamp', 'event_type', 'user_hash', 'mac_hash',
            'nas_ip', 'nas_port', 'acct_session_id',
            'session_time', 'input_octets', 'output_octets',
            'terminate_cause', 'reply_message', 'created_at'
        ]


# -----------------------------------------------------------------------------
# New serializers for additional Zeek log types
# -----------------------------------------------------------------------------

class DNSRecordSerializer(serializers.ModelSerializer):
    timestamp = serializers.SerializerMethodField()
    query_display = serializers.SerializerMethodField()
    
    class Meta:
        model = DNSRecord
        fields = [
            'id', 'ts', 'timestamp', 'uid', 'orig_h_hash', 'resp_h_hash',
            'proto', 'query_hash', 'query_display', 'qclass', 'qtype',
            'qtype_name', 'rcode', 'rcode_name', 'answers', 'TTLs',
            'rejected', 'created_at'
        ]
        read_only_fields = ['id', 'created_at']
    
    def get_timestamp(self, obj):
        return zeek_timestamp_to_iso(obj.ts)
    
    def get_query_display(self, obj):
        # For UI: show a truncated hash, not the original domain
        return obj.query_hash[:16] if obj.query_hash else ""


class HTTPRecordSerializer(serializers.ModelSerializer):
    timestamp = serializers.SerializerMethodField()
    
    class Meta:
        model = HTTPRecord
        fields = [
            'id', 'ts', 'timestamp', 'uid', 'orig_h_hash', 'resp_h_hash',
            'method', 'host_hash', 'uri', 'user_agent', 'status_code',
            'referrer', 'version', 'request_body_len', 'response_body_len',
            'created_at'
        ]
        read_only_fields = ['id', 'created_at']
    
    def get_timestamp(self, obj):
        return zeek_timestamp_to_iso(obj.ts)


class SSLRecordSerializer(serializers.ModelSerializer):
    timestamp = serializers.SerializerMethodField()
    
    class Meta:
        model = SSLRecord
        fields = [
            'id', 'ts', 'timestamp', 'uid', 'orig_h_hash', 'resp_h_hash',
            'server_name_hash', 'issuer', 'subject', 'version', 'cipher',
            'certificate_chain', 'validation_status', 'created_at'
        ]
        read_only_fields = ['id', 'created_at']
    
    def get_timestamp(self, obj):
        return zeek_timestamp_to_iso(obj.ts)


class NoticeRecordSerializer(serializers.ModelSerializer):
    timestamp = serializers.SerializerMethodField()
    
    class Meta:
        model = NoticeRecord
        fields = [
            'id', 'ts', 'timestamp', 'uid', 'note', 'msg', 'sub',
            'src_hash', 'dst_hash', 'p', 'peer_descr', 'actions',
            'suppress_for', 'dropped', 'created_at'
        ]
        read_only_fields = ['id', 'created_at']
    
    def get_timestamp(self, obj):
        return zeek_timestamp_to_iso(obj.ts)


class WeirdRecordSerializer(serializers.ModelSerializer):
    timestamp = serializers.SerializerMethodField()
    
    class Meta:
        model = WeirdRecord
        fields = [
            'id', 'ts', 'timestamp', 'uid', 'orig_h_hash', 'resp_h_hash',
            'name', 'addl', 'peer', 'created_at'
        ]
        read_only_fields = ['id', 'created_at']
    
    def get_timestamp(self, obj):
        return zeek_timestamp_to_iso(obj.ts)


class DHCPRecordSerializer(serializers.ModelSerializer):
    timestamp = serializers.SerializerMethodField()
    
    class Meta:
        model = DHCPRecord
        fields = [
            'id', 'ts', 'timestamp', 'uid', 'orig_h_hash', 'resp_h_hash',
            'mac_hash', 'assigned_ip_hash', 'lease_time', 'msg_type',
            'requested_addr', 'created_at'
        ]
        read_only_fields = ['id', 'created_at']
    
    def get_timestamp(self, obj):
        return zeek_timestamp_to_iso(obj.ts)


# -----------------------------------------------------------------------------
# Upload serializer (unchanged, but remains)
# -----------------------------------------------------------------------------
class LogUploadSerializer(serializers.Serializer):
    file = serializers.FileField()
    source_type = serializers.ChoiceField(
        choices=['ZEEK', 'TCPDUMP', 'WIRESHARK', 'RADIUS', 'CUSTOM']
    )
    description = serializers.CharField(required=False, allow_blank=True, max_length=500)
    
    def validate_file(self, value):
        max_size = getattr(settings, 'MAX_UPLOAD_SIZE', 100 * 1024 * 1024)
        if value.size > max_size:
            raise serializers.ValidationError(
                f"File too large. Maximum size is {max_size / 1024 / 1024:.0f}MB"
            )
        allowed_extensions = getattr(
            settings, 'ALLOWED_UPLOAD_EXTENSIONS',
            ['.log', '.json', '.csv', '.txt']
        )
        ext = '.' + value.name.split('.')[-1].lower() if '.' in value.name else ''
        if ext and ext not in allowed_extensions:
            raise serializers.ValidationError(
                f"Invalid file type. Allowed: {', '.join(allowed_extensions)}"
            )
        return value