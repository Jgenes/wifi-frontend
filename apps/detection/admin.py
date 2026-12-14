from django.contrib import admin
from django.utils.html import format_html
from .models import MLModel, DetectionResult, Alert, AlertHistory, ThreatIntelligence


@admin.register(MLModel)
class MLModelAdmin(admin.ModelAdmin):
    list_display = [
        'name', 'version', 'model_type', 'status_badge',
        'accuracy_display', 'is_default', 'training_completed_at'
    ]
    list_filter = ['model_type', 'status', 'is_default', 'created_at']
    search_fields = ['name', 'version', 'description']
    readonly_fields = ['id', 'created_at', 'updated_at', 'training_completed_at']
    
    fieldsets = (
        (None, {
            'fields': ('name', 'version', 'model_type', 'description')
        }),
        ('Files', {
            'fields': ('model_file', 'scaler_file')
        }),
        ('Performance', {
            'fields': (
                'accuracy', 'precision', 'recall', 'f1_score', 'auc_roc',
                'training_samples'
            )
        }),
        ('Configuration', {
            'fields': ('hyperparameters', 'feature_names')
        }),
        ('Status', {
            'fields': ('status', 'is_default', 'training_completed_at')
        }),
        ('Metadata', {
            'fields': ('id', 'created_at', 'updated_at'),
            'classes': ('collapse',)
        }),
    )
    
    def status_badge(self, obj):
        colors = {
            'TRAINING': 'blue',
            'ACTIVE': 'green',
            'DEPRECATED': 'gray',
            'FAILED': 'red',
        }
        color = colors.get(obj.status, 'gray')
        return format_html(
            '<span style="background:{}; color:white; padding:3px 8px; '
            'border-radius:3px; font-size:11px;">{}</span>',
            color, obj.status
        )
    status_badge.short_description = 'Status'
    
    def accuracy_display(self, obj):
        if obj.accuracy:
            return f"{obj.accuracy:.1%}"
        return '-'
    accuracy_display.short_description = 'Accuracy'


@admin.register(DetectionResult)
class DetectionResultAdmin(admin.ModelAdmin):
    list_display = [
        'id_short', 'model', 'session_id', 'prediction',
        'anomaly_score_display', 'risk_score_display', 'created_at'
    ]
    list_filter = ['prediction', 'model', 'created_at']
    search_fields = ['session__session_id', 'batch_id']
    readonly_fields = ['id', 'created_at', 'updated_at']
    raw_id_fields = ['model', 'session', 'flow']
    
    def id_short(self, obj):
        return str(obj.id)[:8]
    id_short.short_description = 'ID'
    
    def session_id(self, obj):
        return obj.session.session_id if obj.session else '-'
    session_id.short_description = 'Session'
    
    def anomaly_score_display(self, obj):
        return f"{obj.anomaly_score:.2f}"
    anomaly_score_display.short_description = 'Anomaly'
    
    def risk_score_display(self, obj):
        return f"{obj.risk_score:.2f}"
    risk_score_display.short_description = 'Risk'


@admin.register(Alert)
class AlertAdmin(admin.ModelAdmin):
    list_display = [
        'alert_id', 'title_short', 'severity_badge', 'status_badge',
        'risk_score_display', 'assigned_to', 'created_at'
    ]
    list_filter = ['severity', 'status', 'created_at']
    search_fields = ['alert_id', 'title', 'session__session_id']
    readonly_fields = [
        'id', 'alert_id', 'created_at', 'updated_at',
        'acknowledged_at', 'resolved_at'
    ]
    raw_id_fields = ['detection_result', 'session', 'flow', 'assigned_to']
    date_hierarchy = 'created_at'
    
    fieldsets = (
        (None, {
            'fields': ('alert_id', 'title', 'description')
        }),
        ('Classification', {
            'fields': ('severity', 'status', 'risk_score')
        }),
        ('Related', {
            'fields': ('detection_result', 'session', 'flow')
        }),
        ('Assignment', {
            'fields': ('assigned_to',)
        }),
        ('Details', {
            'fields': ('indicator_summary', 'affected_assets', 'model_version', 'feature_set'),
            'classes': ('collapse',)
        }),
        ('Notes', {
            'fields': ('investigation_notes', 'resolution_notes')
        }),
        ('Timestamps', {
            'fields': ('created_at', 'acknowledged_at', 'resolved_at', 'updated_at'),
            'classes': ('collapse',)
        }),
    )
    
    def title_short(self, obj):
        return obj.title[:50] + '...' if len(obj.title) > 50 else obj.title
    title_short.short_description = 'Title'
    
    def severity_badge(self, obj):
        colors = {
            'LOW': 'green',
            'MEDIUM': 'yellow',
            'HIGH': 'orange',
            'CRITICAL': 'red',
        }
        color = colors.get(obj.severity, 'gray')
        return format_html(
            '<span style="background:{}; color:white; padding:3px 8px; '
            'border-radius:3px; font-size:11px;">{}</span>',
            color, obj.severity
        )
    severity_badge.short_description = 'Severity'
    
    def status_badge(self, obj):
        colors = {
            'NEW': 'blue',
            'ACKNOWLEDGED': 'purple',
            'INVESTIGATING': 'orange',
            'RESOLVED': 'green',
            'FALSE_POSITIVE': 'gray',
            'CLOSED': 'gray',
        }
        color = colors.get(obj.status, 'gray')
        return format_html(
            '<span style="background:{}; color:white; padding:3px 8px; '
            'border-radius:3px; font-size:11px;">{}</span>',
            color, obj.status
        )
    status_badge.short_description = 'Status'
    
    def risk_score_display(self, obj):
        return f"{obj.risk_score:.1%}"
    risk_score_display.short_description = 'Risk'


@admin.register(AlertHistory)
class AlertHistoryAdmin(admin.ModelAdmin):
    list_display = ['alert', 'action', 'user', 'created_at']
    list_filter = ['action', 'created_at']
    search_fields = ['alert__alert_id', 'user__username']
    readonly_fields = ['id', 'created_at', 'updated_at']
    raw_id_fields = ['alert', 'user']


@admin.register(ThreatIntelligence)
class ThreatIntelligenceAdmin(admin.ModelAdmin):
    list_display = [
        'indicator_type', 'value_short', 'severity_badge',
        'source', 'is_active', 'expires_at'
    ]
    list_filter = ['indicator_type', 'severity', 'is_active', 'created_at']
    search_fields = ['value', 'description', 'source']
    readonly_fields = ['id', 'value_hash', 'created_at', 'updated_at']
    
    def value_short(self, obj):
        return obj.value[:30] + '...' if len(obj.value) > 30 else obj.value
    value_short.short_description = 'Value'
    
    def severity_badge(self, obj):
        colors = {
            'LOW': 'green',
            'MEDIUM': 'yellow',
            'HIGH': 'orange',
            'CRITICAL': 'red',
        }
        color = colors.get(obj.severity, 'gray')
        return format_html(
            '<span style="background:{}; color:white; padding:3px 8px; '
            'border-radius:3px; font-size:11px;">{}</span>',
            color, obj.severity
        )
    severity_badge.short_description = 'Severity'