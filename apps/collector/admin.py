from django.contrib import admin
from django.utils.html import format_html
from .models import DataSource, RawLogFile, ConnectionRecord, RADIUSRecord


@admin.register(DataSource)
class DataSourceAdmin(admin.ModelAdmin):
    list_display = ['name', 'source_type', 'is_active', 'last_seen', 'files_count', 'created_at']
    list_filter = ['source_type', 'is_active', 'created_at']
    search_fields = ['name', 'description', 'ip_address']
    readonly_fields = ['id', 'api_key', 'last_seen', 'created_at', 'updated_at']
    
    fieldsets = (
        (None, {
            'fields': ('name', 'source_type', 'description')
        }),
        ('Connection', {
            'fields': ('ip_address', 'location', 'api_key')
        }),
        ('Status', {
            'fields': ('is_active', 'last_seen')
        }),
        ('Metadata', {
            'fields': ('id', 'metadata', 'created_at', 'updated_at'),
            'classes': ('collapse',)
        }),
    )
    
    def files_count(self, obj):
        return obj.log_files.count()
    files_count.short_description = 'Files'


@admin.register(RawLogFile)
class RawLogFileAdmin(admin.ModelAdmin):
    list_display = [
        'file_name', 'data_source', 'status_badge', 'records_count',
        'file_size_display', 'created_at'
    ]
    list_filter = ['status', 'data_source', 'created_at']
    search_fields = ['file_name', 'file_hash']
    readonly_fields = [
        'id', 'file_hash', 'file_size', 'records_count',
        'processing_started_at', 'processing_completed_at',
        'created_at', 'updated_at'
    ]
    raw_id_fields = ['data_source']
    
    def status_badge(self, obj):
        colors = {
            'UPLOADED': 'blue',
            'PROCESSING': 'orange',
            'PROCESSED': 'green',
            'FAILED': 'red',
            'ARCHIVED': 'gray',
        }
        color = colors.get(obj.status, 'gray')
        return format_html(
            '<span style="background:{}; color:white; padding:3px 8px; '
            'border-radius:3px; font-size:11px;">{}</span>',
            color, obj.status
        )
    status_badge.short_description = 'Status'
    
    def file_size_display(self, obj):
        from apps.core.utils import format_file_size
        return format_file_size(obj.file_size)
    file_size_display.short_description = 'Size'


@admin.register(ConnectionRecord)
class ConnectionRecordAdmin(admin.ModelAdmin):
    list_display = ['uid', 'proto', 'service', 'conn_state', 'duration', 'total_bytes', 'created_at']
    list_filter = ['proto', 'service', 'conn_state', 'created_at']
    search_fields = ['uid', 'orig_h_hash', 'resp_h_hash']
    readonly_fields = ['id', 'log_file', 'created_at', 'updated_at']
    raw_id_fields = ['log_file']
    
    def total_bytes(self, obj):
        return (obj.orig_bytes or 0) + (obj.resp_bytes or 0)
    total_bytes.short_description = 'Total Bytes'


@admin.register(RADIUSRecord)
class RADIUSRecordAdmin(admin.ModelAdmin):
    list_display = ['event_type', 'user_hash_short', 'nas_ip', 'session_time', 'timestamp']
    list_filter = ['event_type', 'timestamp']
    search_fields = ['user_hash', 'mac_hash', 'acct_session_id']
    readonly_fields = ['id', 'created_at', 'updated_at']
    
    def user_hash_short(self, obj):
        return obj.user_hash[:12] + '...' if obj.user_hash else '-'
    user_hash_short.short_description = 'User Hash'