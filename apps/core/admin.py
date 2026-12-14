from django.contrib import admin
from django.utils.html import format_html
from .models import AuditLog, SystemConfiguration, ProcessingStatus


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = [
        'action_type', 'user', 'ip_address', 'request_method',
        'request_path', 'status_code', 'created_at'
    ]
    list_filter = ['action_type', 'status_code', 'created_at']
    search_fields = ['user__username', 'ip_address', 'description']
    readonly_fields = [
        'id', 'user', 'action_type', 'description', 'ip_address',
        'user_agent', 'request_method', 'request_path', 'request_data',
        'response_data', 'status_code', 'duration_ms', 'created_at'
    ]
    ordering = ['-created_at']
    date_hierarchy = 'created_at'
    
    def has_add_permission(self, request):
        return False
    
    def has_change_permission(self, request, obj=None):
        return False
    
    def has_delete_permission(self, request, obj=None):
        return request.user.is_superuser


@admin.register(SystemConfiguration)
class SystemConfigurationAdmin(admin.ModelAdmin):
    list_display = ['key', 'value_type', 'is_active', 'is_sensitive', 'updated_at']
    list_filter = ['value_type', 'is_active', 'is_sensitive']
    search_fields = ['key', 'description']
    readonly_fields = ['id', 'created_at', 'updated_at']
    
    fieldsets = (
        (None, {
            'fields': ('key', 'value', 'value_type')
        }),
        ('Status', {
            'fields': ('is_active', 'is_sensitive')
        }),
        ('Info', {
            'fields': ('description', 'created_at', 'updated_at')
        }),
    )


@admin.register(ProcessingStatus)
class ProcessingStatusAdmin(admin.ModelAdmin):
    list_display = [
        'operation_type', 'operation_id', 'status', 'progress_bar',
        'started_at', 'completed_at'
    ]
    list_filter = ['status', 'operation_type', 'created_at']
    search_fields = ['operation_id', 'message']
    readonly_fields = ['id', 'created_at', 'updated_at']
    
    def progress_bar(self, obj):
        color = 'green' if obj.progress == 100 else 'blue'
        if obj.status == 'FAILED':
            color = 'red'
        return format_html(
            '<div style="width:100px; background:#ddd; border-radius:3px;">'
            '<div style="width:{}%; background:{}; height:20px; border-radius:3px;"></div>'
            '</div> {}%',
            obj.progress, color, obj.progress
        )
    progress_bar.short_description = 'Progress'