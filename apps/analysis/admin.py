from django.contrib import admin
from django.utils.html import format_html
from .models import Session, SessionFeatures, FlowFeatures


@admin.register(Session)
class SessionAdmin(admin.ModelAdmin):
    list_display = [
        'session_id', 'device_hash_short', 'ap_id', 'start_time',
        'duration_display', 'connection_count', 'risk_badge', 'label'
    ]
    list_filter = ['label', 'ap_id', 'start_time']
    search_fields = ['session_id', 'device_hash']
    readonly_fields = [
        'id', 'session_id', 'created_at', 'updated_at', 'labeled_at'
    ]
    date_hierarchy = 'start_time'
    raw_id_fields = ['labeled_by']
    
    fieldsets = (
        (None, {
            'fields': ('session_id', 'device_hash', 'user_hash', 'ap_id')
        }),
        ('Time', {
            'fields': ('start_time', 'end_time', 'duration')
        }),
        ('Traffic', {
            'fields': (
                'connection_count', 'bytes_up', 'bytes_down',
                'packets_up', 'packets_down'
            )
        }),
        ('Risk & Label', {
            'fields': (
                'risk_score', 'label', 'label_source',
                'label_confidence', 'labeled_at', 'labeled_by'
            )
        }),
        ('Metadata', {
            'fields': ('metadata', 'created_at', 'updated_at'),
            'classes': ('collapse',)
        }),
    )
    
    def device_hash_short(self, obj):
        return obj.device_hash[:12] + '...' if obj.device_hash else '-'
    device_hash_short.short_description = 'Device'
    
    def duration_display(self, obj):
        if obj.duration:
            return f"{obj.duration:.1f}s"
        return '-'
    duration_display.short_description = 'Duration'
    
    def risk_badge(self, obj):
        if obj.risk_score is None:
            return '-'
        
        if obj.risk_score >= 0.8:
            color = 'red'
        elif obj.risk_score >= 0.6:
            color = 'orange'
        elif obj.risk_score >= 0.3:
            color = 'yellow'
        else:
            color = 'green'
        
        return format_html(
            '<span style="background:{}; color:white; padding:2px 8px; '
            'border-radius:3px; font-size:11px;">{:.1}</span>',
            color, obj.risk_score
        )
    risk_badge.short_description = 'Risk'


@admin.register(SessionFeatures)
class SessionFeaturesAdmin(admin.ModelAdmin):
    list_display = [
        'session', 'total_bytes', 'total_packets',
        'unique_dest_ips', 'success_ratio_display', 'extractor_version'
    ]
    list_filter = ['extractor_version', 'created_at']
    search_fields = ['session__session_id']
    readonly_fields = ['id', 'session', 'created_at', 'updated_at', 'extraction_timestamp']
    raw_id_fields = ['session']
    
    def success_ratio_display(self, obj):
        return f"{obj.success_ratio:.1%}"
    success_ratio_display.short_description = 'Success Ratio'


@admin.register(FlowFeatures)
class FlowFeaturesAdmin(admin.ModelAdmin):
    list_display = [
        'flow_id', 'protocol', 'service', 'bytes_total',
        'duration', 'anomaly_score_display', 'alert_flag'
    ]
    list_filter = ['protocol', 'service', 'alert_flag', 'created_at']
    search_fields = ['flow_id', 'session__session_id']
    readonly_fields = ['id', 'created_at', 'updated_at']
    raw_id_fields = ['connection', 'session']
    
    def anomaly_score_display(self, obj):
        if obj.anomaly_score is None:
            return '-'
        return f"{obj.anomaly_score:.2f}"
    anomaly_score_display.short_description = 'Anomaly Score'