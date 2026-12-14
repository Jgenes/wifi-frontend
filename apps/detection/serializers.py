"""
apps/detection/serializers.py

CHANGES IN THIS VERSION:
- SessionMinimalForAlertSerializer.get_dest_mac / get_dest_ip used to run
  obj.connections.all()[:1] — TWO extra queries per alert, unprefetched,
  against the large ConnectionRecord table. For a 20-alert page that's
  40 extra queries.
  Fix: read from `obj.prefetched_connections`, which the view populates
  with a single Prefetch(..., to_attr='prefetched_connections') query for
  the whole page (see apps/dashboard/views.py -> alert_list_queryset()).
  If a caller uses this serializer on a queryset that wasn't built with
  that prefetch, it falls back to the direct (slower) query rather than
  raising an AttributeError — so this stays correct everywhere, just
  fast specifically where the prefetch is in place.
- AlertListSerializer's underlying queryset must use select_related(
  'detection_result') — enforced at the view level (alert_list_queryset),
  not here, since serializers can't fix a caller's missing select_related.
  Left a note on the class so this doesn't regress.
"""
from rest_framework import serializers
from django.contrib.auth.models import User
from .models import MLModel, DetectionResult, Alert, AlertHistory, ThreatIntelligence
from apps.analysis.serializers import SessionListSerializer, FlowFeaturesSerializer


class MLModelSerializer(serializers.ModelSerializer):
    """Serializer for MLModel"""

    class Meta:
        model = MLModel
        fields = [
            'id', 'name', 'version', 'model_type', 'description',
            'accuracy', 'precision', 'recall', 'f1_score', 'auc_roc',
            'training_samples', 'feature_names', 'hyperparameters',
            'status', 'is_default', 'training_completed_at', 'created_at'
        ]
        read_only_fields = ['id', 'created_at']


class MLModelCreateSerializer(serializers.ModelSerializer):
    """Serializer for creating ML models"""

    class Meta:
        model = MLModel
        fields = [
            'name', 'version', 'model_type', 'description',
            'hyperparameters', 'is_default'
        ]


class FeatureImportanceSerializer(serializers.Serializer):
    """Serializer for feature importance data"""
    name = serializers.CharField()
    importance = serializers.FloatField()
    value = serializers.FloatField()


class DetectionResultSerializer(serializers.ModelSerializer):
    model_name = serializers.CharField(source='model.name', read_only=True)
    model_version = serializers.CharField(source='model.version', read_only=True)
    session_id = serializers.CharField(source='session.session_id', read_only=True)

    is_anomaly = serializers.SerializerMethodField()
    features_used = serializers.SerializerMethodField()
    top_features = serializers.SerializerMethodField()

    class Meta:
        model = DetectionResult
        fields = [
            'id', 'model_name', 'model_version', 'session_id',
            'anomaly_score', 'risk_score', 'confidence',
            'prediction', 'predicted_class',
            'is_anomaly', 'features_used', 'top_features',
            'inference_time_ms', 'batch_id', 'created_at'
        ]

    def get_is_anomaly(self, obj):
        # Handle both model instances and dictionaries
        if isinstance(obj, dict):
            prediction = obj.get('prediction', 'normal')
            anomaly_score = obj.get('anomaly_score', 0)
        else:
            prediction = obj.prediction
            anomaly_score = obj.anomaly_score
        return prediction == 'anomaly' or anomaly_score > 0.7

    def get_features_used(self, obj):
        if isinstance(obj, dict):
            # If dict, try to get from a 'model' dict or direct field
            model = obj.get('model')
            if isinstance(model, dict):
                feature_names = model.get('feature_names')
                if feature_names:
                    return len(feature_names)
            return 0
        else:
            if obj.model and obj.model.feature_names:
                return len(obj.model.feature_names)
        return 0

    def get_top_features(self, obj):
        if isinstance(obj, dict):
            # Look for top_features in dict
            top_features = obj.get('top_features', [])
            if not top_features:
                return []
            # Convert each item to the expected structure
            formatted = []
            for feature in top_features[:5]:
                if isinstance(feature, dict):
                    formatted.append({
                        'name': feature.get('name', 'Unknown'),
                        'importance': feature.get('importance', 0.0),
                        'value': feature.get('value', 0.0)
                    })
                elif isinstance(feature, str):
                    formatted.append({
                        'name': feature,
                        'importance': 1.0,
                        'value': 0.0
                    })
            return formatted
        else:
            # Model instance
            if not obj.top_features:
                return []
            formatted = []
            for feature in obj.top_features[:5]:
                if isinstance(feature, dict):
                    formatted.append({
                        'name': feature.get('name', 'Unknown'),
                        'importance': feature.get('importance', 0.0),
                        'value': feature.get('value', 0.0)
                    })
                elif isinstance(feature, str):
                    formatted.append({
                        'name': feature,
                        'importance': 1.0,
                        'value': 0.0
                    })
            return formatted


class DetectionResultDetailSerializer(DetectionResultSerializer):
    """Detailed detection result serializer"""
    model = MLModelSerializer(read_only=True)
    session = serializers.SerializerMethodField()
    attack_details = serializers.SerializerMethodField()

    class Meta(DetectionResultSerializer.Meta):
        fields = DetectionResultSerializer.Meta.fields + [
            'model',
            'session',
            'attack_details'
        ]

    def get_session(self, obj):
        """Get session details"""
        if not obj.session:
            return None

        return SessionListSerializer(obj.session).data

    def get_attack_details(self, obj):
        """Get attack type and details"""
        if obj.prediction == 'anomaly':
            # Determine attack type from top features
            attack_type = 'Anomalous Behavior'
            indicators = []

            if obj.top_features:
                for feature in obj.top_features[:3]:
                    if isinstance(feature, dict):
                        name = feature.get('name', '').lower()
                        value = feature.get('value', 0)

                        if 'scan' in name or 'port' in name:
                            attack_type = 'Port Scanning'
                            indicators.append(f"High port diversity: {value}")
                        elif 'ssh' in name and 'failed' in name:
                            attack_type = 'SSH Brute Force'
                            indicators.append(f"Failed SSH attempts: {value}")
                        elif 'upload' in name or 'bytes_per' in name:
                            attack_type = 'Data Exfiltration'
                            indicators.append(f"Unusual data transfer: {value}")
                        elif 'failure' in name or 'rejected' in name:
                            attack_type = 'Authentication Attack'
                            indicators.append(f"Connection failures: {value}")

            return {
                'attack_type': attack_type,
                'indicators': indicators,
                'severity': 'high' if obj.risk_score > 0.8 else 'medium' if obj.risk_score > 0.5 else 'low'
            }

        return {
            'attack_type': obj.predicted_class or 'Normal',
            'indicators': [],
            'severity': 'low'
        }


class DetectionStatsSerializer(serializers.Serializer):
    """Serializer for detection statistics"""
    total_predictions = serializers.IntegerField()
    anomalies_detected = serializers.IntegerField()
    normal_traffic = serializers.IntegerField()
    avg_confidence = serializers.FloatField()
    avg_anomaly_score = serializers.FloatField()
    model_accuracy = serializers.FloatField()
    recent_detections = DetectionResultSerializer(many=True)


class UserMinimalSerializer(serializers.ModelSerializer):
    """Minimal user serializer"""

    class Meta:
        model = User
        fields = ['id', 'username', 'email']


class DetectionResultMinimalSerializer(serializers.ModelSerializer):
    """Minimal detection result for alert display"""
    attack_type = serializers.SerializerMethodField()

    class Meta:
        model = DetectionResult
        fields = ['attack_type', 'confidence', 'anomaly_score']

    def get_attack_type(self, obj):
        """Determine attack type from detection"""
        if obj.prediction == 'anomaly':
            if obj.top_features:
                for feature in obj.top_features:
                    if isinstance(feature, dict):
                        name = feature.get('name', '').lower()
                        if 'scan' in name or 'port' in name:
                            return 'Port Scanning'
                        elif 'ssh' in name:
                            return 'SSH Brute Force'
                        elif 'upload' in name or 'exfil' in name:
                            return 'Data Exfiltration'
                        elif 'failure' in name or 'rejected' in name:
                            return 'Authentication Attack'
            return 'Anomalous Behavior'
        return obj.predicted_class or 'Normal Traffic'


class SessionMinimalForAlertSerializer(serializers.Serializer):
    """Session data formatted for alert display"""
    session_id = serializers.CharField()
    source_mac = serializers.SerializerMethodField()
    source_ip = serializers.SerializerMethodField()
    dest_mac = serializers.SerializerMethodField()
    dest_ip = serializers.SerializerMethodField()
    access_point = serializers.CharField(source='ap_identifier')
    ssid = serializers.SerializerMethodField()

    def get_source_mac(self, obj):
        """Return truncated MAC hash for display"""
        if obj.device_mac_hash:
            return f"MAC-{obj.device_mac_hash[:12]}"
        return "-"

    def get_source_ip(self, obj):
        """Return truncated IP hash for display"""
        if obj.device_hash:
            return f"IP-{obj.device_hash[:12]}"
        return "-"

    def _first_connection(self, obj):
        """
        Return the first related ConnectionRecord without triggering a
        fresh query when the caller already prefetched it.

        The dashboard/alerts views build their queryset with:
            Prefetch('session__connections', ..., to_attr='prefetched_connections')
        which fetches every session's connections in ONE extra query for
        the whole page. When that's present we just read the in-memory
        list. If some other caller uses this serializer without that
        prefetch, we fall back to a direct query so nothing breaks —
        it's just not optimized for that call site.
        """
        prefetched = getattr(obj, 'prefetched_connections', None)
        if prefetched is not None:
            return prefetched[0] if prefetched else None
        conns = obj.connections.all()[:1]
        return conns[0] if conns else None

    def get_dest_mac(self, obj):
        """Get destination MAC from first connection"""
        conn = self._first_connection(obj)
        if conn and conn.resp_l2_addr_hash:
            return f"MAC-{conn.resp_l2_addr_hash[:12]}"
        return "-"

    def get_dest_ip(self, obj):
        """Get destination IP from first connection"""
        conn = self._first_connection(obj)
        if conn and conn.resp_h_hash:
            return f"IP-{conn.resp_h_hash[:12]}"
        return "-"

    def get_ssid(self, obj):
        """Extract SSID from metadata if available"""
        return obj.metadata.get('ssid', obj.ap_identifier or '-')


class AlertHistorySerializer(serializers.ModelSerializer):
    """Serializer for AlertHistory"""
    user_name = serializers.CharField(source='user.username', read_only=True)
    user = serializers.SerializerMethodField()
    timestamp = serializers.DateTimeField(source='created_at')
    details = serializers.SerializerMethodField()

    class Meta:
        model = AlertHistory
        fields = [
            'id', 'action', 'user', 'user_name', 'old_value', 'new_value',
            'comment', 'details', 'timestamp', 'created_at'
        ]

    def get_user(self, obj):
        return obj.user.username if obj.user else 'System'

    def get_details(self, obj):
        if getattr(obj, 'comment', None):
            return obj.comment
        if obj.action == 'STATUS_CHANGED':
            old = (obj.old_value or {}).get('status')
            new = (obj.new_value or {}).get('status')
            return f'Status changed from {old} to {new}'
        if obj.action == 'NOTE_ADDED':
            note = (obj.new_value or {}).get('note', '')
            return f'Note added: {note}'
        return ''


class AlertListSerializer(serializers.ModelSerializer):
    """
    Lightweight serializer for alert list.

    IMPORTANT: any queryset feeding this serializer must use
        .select_related('session', 'detection_result', 'assigned_to')
        .prefetch_related(Prefetch('session__connections', ..., to_attr='prefetched_connections'))
    (see apps/dashboard/views.py -> alert_list_queryset()). Without that,
    every row here triggers extra queries for detection_result and for
    SessionMinimalForAlertSerializer's dest_ip/dest_mac lookups.
    """
    session = SessionMinimalForAlertSerializer(read_only=True)
    assigned_to_name = serializers.CharField(source='assigned_to.username', read_only=True)
    detection_result = DetectionResultMinimalSerializer(read_only=True)

    # Also provide flat fields for backward compatibility
    source_ip = serializers.SerializerMethodField()
    access_point = serializers.CharField(source='session.ap_identifier', read_only=True)
    detection_type = serializers.SerializerMethodField()

    class Meta:
        model = Alert
        fields = [
            'id', 'alert_id', 'title', 'severity', 'status',
            'risk_score',
            'session',  # Nested session object
            'detection_result',  # Nested detection object
            'assigned_to_name',
            # Flat fields for table display
            'source_ip',
            'access_point',
            'detection_type',
            'created_at', 'acknowledged_at', 'resolved_at'
        ]

    def get_source_ip(self, obj):
        """Truncated IP for table display"""
        if obj.source_ip_hash:
            return f"IP-{obj.source_ip_hash[:12]}"
        elif obj.session:
            return f"IP-{obj.session.device_hash[:12]}"
        return "-"

    def get_detection_type(self, obj):
        """Get detection type from detection result"""
        if obj.detection_result:
            return self.get_attack_type(obj.detection_result)
        return "-"

    def get_attack_type(self, detection_result):
        """Determine attack type"""
        if detection_result.prediction == 'anomaly':
            if detection_result.top_features:
                for feature in detection_result.top_features:
                    if isinstance(feature, dict):
                        name = feature.get('name', '').lower()
                        if 'scan' in name:
                            return 'Port Scanning'
                        elif 'ssh' in name:
                            return 'SSH Brute Force'
                        elif 'upload' in name:
                            return 'Data Exfiltration'
                        elif 'failure' in name:
                            return 'Auth Attack'
            return 'Anomaly'
        return detection_result.predicted_class or 'Unknown'


class AlertIndicatorSerializer(serializers.Serializer):
    """Serializer for individual indicators"""
    id = serializers.CharField()
    name = serializers.CharField()
    value = serializers.CharField()
    severity = serializers.CharField()
    description = serializers.CharField(required=False, allow_blank=True)


class AlertDetailSerializer(serializers.ModelSerializer):
    """Detailed serializer for single alert"""
    session = SessionMinimalForAlertSerializer(read_only=True)
    detection_result = DetectionResultMinimalSerializer(read_only=True)
    assigned_to = UserMinimalSerializer(read_only=True)
    history = AlertHistorySerializer(many=True, read_only=True)
    indicators = serializers.SerializerMethodField()

    class Meta:
        model = Alert
        fields = [
            'id', 'alert_id', 'title', 'description', 'severity', 'status',
            'risk_score',
            'indicator_summary',
            'indicators',  # Formatted indicators
            'affected_assets',
            'model_version', 'feature_set',
            'session',
            'detection_result',
            'assigned_to',
            'investigation_notes', 'resolution_notes',
            'history',
            'created_at', 'acknowledged_at', 'resolved_at', 'updated_at'
        ]

    def get_indicators(self, obj):
        """Convert indicator_summary to array of indicators"""
        summary = obj.indicator_summary or {}
        indicators = []

        # Check if already has indicators array
        if 'indicators' in summary and isinstance(summary['indicators'], list):
            return summary['indicators']

        # Extract from factors
        if 'factors' in summary:
            for idx, factor in enumerate(summary['factors']):
                name = factor.get('name', f'Factor {idx + 1}')
                contribution = factor.get('contribution', 0)

                indicator = {
                    'id': str(idx + 1),
                    'name': name.replace('_', ' ').title(),
                    'value': f"{contribution:.3f}",
                    'severity': self._contribution_to_severity(contribution),
                    'description': ''
                }

                # Add details if available
                if 'details' in factor and factor['details']:
                    details_text = []
                    for detail in factor['details'][:3]:
                        if isinstance(detail, dict):
                            ind = detail.get('indicator', '')
                            val = detail.get('value', '')
                            details_text.append(f"{ind}: {val}")
                    indicator['description'] = '; '.join(details_text)

                indicators.append(indicator)

        # Fall back to general indicators
        elif 'indicators' in summary:
            for idx, (key, value) in enumerate(summary['indicators'].items()):
                indicators.append({
                    'id': str(idx + 1),
                    'name': key.replace('_', ' ').title(),
                    'value': str(value),
                    'severity': 'MEDIUM',
                    'description': ''
                })

        return indicators

    def _contribution_to_severity(self, contribution):
        """Map contribution score to severity"""
        if contribution >= 0.3:
            return 'CRITICAL'
        elif contribution >= 0.2:
            return 'HIGH'
        elif contribution >= 0.1:
            return 'MEDIUM'
        else:
            return 'LOW'


class AlertUpdateSerializer(serializers.ModelSerializer):
    """Serializer for updating alerts"""
    comment = serializers.CharField(write_only=True, required=False, allow_blank=True)

    class Meta:
        model = Alert
        fields = ['status', 'assigned_to', 'investigation_notes', 'resolution_notes', 'comment']

    def validate_status(self, value):
        valid_statuses = [s[0] for s in Alert.Status.choices]
        if value not in valid_statuses:
            raise serializers.ValidationError(f"Invalid status. Must be one of: {valid_statuses}")
        return value


class AlertAssignSerializer(serializers.Serializer):
    """Serializer for assigning alerts"""
    assigned_to = serializers.PrimaryKeyRelatedField(queryset=User.objects.all())
    comment = serializers.CharField(required=False, allow_blank=True)


class ThreatIntelligenceSerializer(serializers.ModelSerializer):
    """Serializer for ThreatIntelligence"""

    class Meta:
        model = ThreatIntelligence
        fields = [
            'id', 'indicator_type', 'value', 'value_hash', 'description',
            'severity', 'source', 'is_active', 'expires_at', 'tags',
            'created_at', 'updated_at'
        ]
        read_only_fields = ['id', 'value_hash', 'created_at', 'updated_at']


class ThreatIntelligenceCreateSerializer(serializers.ModelSerializer):
    """Serializer for creating threat intel"""

    class Meta:
        model = ThreatIntelligence
        fields = [
            'indicator_type', 'value', 'description',
            'severity', 'source', 'expires_at', 'tags'
        ]


class TrafficVolumePointSerializer(serializers.Serializer):
    """Serializer for traffic volume data points"""
    timestamp = serializers.DateTimeField()
    bytes_in = serializers.IntegerField()
    bytes_out = serializers.IntegerField()
    sessions = serializers.IntegerField()


class RiskyDeviceSerializer(serializers.Serializer):
    """Serializer for risky device data"""
    mac_address = serializers.CharField()
    ip_address = serializers.CharField()
    risk_score = serializers.FloatField()
    alert_count = serializers.IntegerField()
    session_count = serializers.IntegerField()
    last_seen = serializers.DateTimeField()


class NetworkSummarySerializer(serializers.Serializer):
    """Serializer for network summary"""
    total_sessions = serializers.IntegerField()
    total_bytes = serializers.IntegerField()
    unique_devices = serializers.IntegerField()
    avg_risk_score = serializers.FloatField()
    alerts_generated = serializers.IntegerField()
    anomalies_detected = serializers.IntegerField()


class NetworkReportSerializer(serializers.Serializer):
    """Serializer for complete network report"""
    period = serializers.CharField()
    generated_at = serializers.DateTimeField()
    summary = NetworkSummarySerializer()
    traffic_volume = TrafficVolumePointSerializer(many=True)
    top_risky_devices = RiskyDeviceSerializer(many=True)


class PeriodComparisonSerializer(serializers.Serializer):
    """Serializer for period comparison data"""
    sessions_change = serializers.FloatField()
    alerts_change = serializers.FloatField()
    risk_change = serializers.FloatField()
    traffic_change = serializers.FloatField()


class ExecutiveSummarySerializer(serializers.Serializer):
    """Serializer for executive summary"""
    overall_risk_level = serializers.CharField()
    risk_trend = serializers.CharField()
    key_findings = serializers.ListField(child=serializers.CharField())
    critical_issues = serializers.IntegerField()
    action_items = serializers.ListField(child=serializers.CharField())
    period_comparison = PeriodComparisonSerializer()


class SecurityMetricsSerializer(serializers.Serializer):
    """Serializer for security metrics"""
    threat_score = serializers.FloatField()
    vulnerability_score = serializers.FloatField()
    response_time_avg = serializers.FloatField()
    detection_rate = serializers.FloatField()
    false_positive_rate = serializers.FloatField()
    mttr = serializers.FloatField()


class AttackBreakdownSerializer(serializers.Serializer):
    """Serializer for attack breakdown data"""
    attack_type = serializers.CharField()
    count = serializers.IntegerField()
    percentage = serializers.FloatField()
    severity = serializers.CharField()
    trend = serializers.CharField()


class AlertTimelinePointSerializer(serializers.Serializer):
    """Serializer for alert timeline points"""
    timestamp = serializers.DateTimeField()
    critical = serializers.IntegerField()
    high = serializers.IntegerField()
    medium = serializers.IntegerField()
    low = serializers.IntegerField()
    total = serializers.IntegerField()


class RiskCategorySerializer(serializers.Serializer):
    """Serializer for risk categories"""
    category = serializers.CharField()
    score = serializers.FloatField()
    weight = serializers.FloatField()
    factors = serializers.ListField(child=serializers.CharField())


class RiskAnalysisSerializer(serializers.Serializer):
    """Serializer for risk analysis"""
    overall_score = serializers.FloatField()
    trend = serializers.FloatField()
    high_risk_devices = serializers.IntegerField()
    vulnerable_access_points = serializers.IntegerField()
    risk_by_category = RiskCategorySerializer(many=True)


class RiskHeatmapDataSerializer(serializers.Serializer):
    """Serializer for risk heatmap data"""
    hour = serializers.IntegerField()
    day = serializers.IntegerField()
    risk_score = serializers.FloatField()
    session_count = serializers.IntegerField()


class ProtocolDistributionSerializer(serializers.Serializer):
    """Serializer for protocol distribution"""
    protocol = serializers.CharField()
    bytes = serializers.IntegerField()
    sessions = serializers.IntegerField()
    percentage = serializers.FloatField()
    risk_level = serializers.CharField()


class AIInsightSerializer(serializers.Serializer):
    """Serializer for AI insights"""
    id = serializers.CharField()
    type = serializers.CharField()
    severity = serializers.CharField()
    title = serializers.CharField()
    description = serializers.CharField()
    confidence = serializers.FloatField()
    related_entities = serializers.ListField(child=serializers.CharField())
    suggested_actions = serializers.ListField(child=serializers.CharField())


class RecommendationSerializer(serializers.Serializer):
    """Serializer for recommendations"""
    id = serializers.CharField()
    priority = serializers.CharField()
    category = serializers.CharField()
    title = serializers.CharField()
    description = serializers.CharField()
    impact = serializers.CharField()
    effort = serializers.CharField()
    status = serializers.CharField()


class ComplianceFrameworkSerializer(serializers.Serializer):
    """Serializer for compliance framework status"""
    name = serializers.CharField()
    score = serializers.IntegerField()
    controls_met = serializers.IntegerField()
    controls_total = serializers.IntegerField()


class ComplianceIssueSerializer(serializers.Serializer):
    """Serializer for compliance issues"""
    id = serializers.CharField()
    framework = serializers.CharField()
    control = serializers.CharField()
    description = serializers.CharField()
    severity = serializers.CharField()


class ComplianceStatusSerializer(serializers.Serializer):
    """Serializer for compliance status"""
    frameworks = ComplianceFrameworkSerializer(many=True)
    overall_score = serializers.IntegerField()
    issues = ComplianceIssueSerializer(many=True)


class EnhancedNetworkReportSerializer(serializers.Serializer):
    """Serializer for complete enhanced network report"""
    id = serializers.CharField()
    type = serializers.CharField()
    period = serializers.CharField()
    generated_at = serializers.DateTimeField()
    generated_by = serializers.CharField()

    # Executive summary
    executive_summary = ExecutiveSummarySerializer(required=False)

    # Core data
    summary = NetworkSummarySerializer()
    traffic_volume = TrafficVolumePointSerializer(many=True)
    top_risky_devices = RiskyDeviceSerializer(many=True)

    # Security metrics
    security_metrics = SecurityMetricsSerializer(required=False)
    attack_breakdown = AttackBreakdownSerializer(many=True, required=False)
    alert_timeline = AlertTimelinePointSerializer(many=True, required=False)

    # Risk analysis
    risk_analysis = RiskAnalysisSerializer(required=False)
    risk_heatmap = RiskHeatmapDataSerializer(many=True, required=False)

    # Protocol analysis
    protocol_distribution = ProtocolDistributionSerializer(many=True, required=False)

    # AI insights
    insights = AIInsightSerializer(many=True)
    recommendations = RecommendationSerializer(many=True)

    # Compliance
    compliance_status = ComplianceStatusSerializer(required=False)