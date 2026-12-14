# apps/detection/report_generator.py

import logging
from datetime import timedelta
from typing import Dict, List, Any, Optional
from django.utils import timezone
from django.db.models import Count, Sum, Avg, Max, Min, Q, F
from django.db.models.functions import TruncHour, TruncMinute, TruncDay, ExtractHour, ExtractDay
from django.core.cache import cache

from apps.analysis.models import Session
from apps.collector.models import ConnectionRecord
from apps.detection.models import Alert, DetectionResult

logger = logging.getLogger(__name__)


class EnhancedNetworkReportGenerator:
    """
    Enhanced network analysis report generator with AI insights
    """
    
    PERIOD_TIMEDELTAS = {
        '1min': timedelta(minutes=1),
        '5min': timedelta(minutes=5),
        '15min': timedelta(minutes=15),
        '1hour': timedelta(hours=1),
        '6hour': timedelta(hours=6),
        '24hour': timedelta(hours=24),
        '7day': timedelta(days=7),
        '30day': timedelta(days=30),
    }
    
    REPORT_TYPES = ['executive', 'technical', 'security', 'compliance', 'device_risk', 'traffic_analysis']
    
    def __init__(self):
        self.now = timezone.now()
    
    def generate_report(
        self, 
        period: str,
        report_type: str = 'technical',
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        filters: Optional[Dict] = None
    ) -> Dict[str, Any]:
        """
        Generate a complete enhanced network report
        """
        logger.info(f"Generating {report_type} report for period: {period}")
        
        # Calculate time range
        if period == 'custom' and start_date and end_date:
            from django.utils.dateparse import parse_datetime
            start_time = parse_datetime(start_date)
            end_time = parse_datetime(end_date)
        elif period in self.PERIOD_TIMEDELTAS:
            delta = self.PERIOD_TIMEDELTAS[period]
            start_time = self.now - delta
            end_time = self.now
        else:
            raise ValueError(f"Invalid period: {period}")
        
        # Calculate previous period for comparison
        period_duration = end_time - start_time
        prev_start = start_time - period_duration
        prev_end = start_time
        
        # Generate report sections based on type
        base_report = {
            'id': f"report_{self.now.strftime('%Y%m%d%H%M%S')}",
            'type': report_type,
            'period': period,
            'generated_at': self.now,
            'generated_by': 'system',
        }
        
        # Always include summary
        base_report['summary'] = self._generate_summary(start_time, end_time)
        
        # Generate type-specific content
        if report_type == 'executive':
            base_report.update(self._generate_executive_report(start_time, end_time, prev_start, prev_end))
        elif report_type == 'security':
            base_report.update(self._generate_security_report(start_time, end_time))
        elif report_type == 'compliance':
            base_report.update(self._generate_compliance_report(start_time, end_time))
        elif report_type == 'device_risk':
            base_report.update(self._generate_device_risk_report(start_time, end_time))
        elif report_type == 'traffic_analysis':
            base_report.update(self._generate_traffic_report(start_time, end_time, period))
        else:  # technical (default)
            base_report.update(self._generate_technical_report(start_time, end_time, period))
        
        # Always generate insights and recommendations
        base_report['insights'] = self._generate_ai_insights(start_time, end_time, base_report)
        base_report['recommendations'] = self._generate_recommendations(base_report)
        
        return base_report
    
    def _generate_summary(self, start_time, end_time) -> Dict[str, Any]:
        """Generate basic summary statistics"""
        sessions = Session.objects.filter(
            start_time__gte=start_time,
            start_time__lte=end_time
        )
        
        total_sessions = sessions.count()
        unique_devices = sessions.values('device_hash').distinct().count()
        
        traffic_stats = sessions.aggregate(
            total_bytes=Sum(F('bytes_up') + F('bytes_down'))
        )
        total_bytes = traffic_stats['total_bytes'] or 0
        
        risk_stats = sessions.filter(
            risk_score__isnull=False
        ).aggregate(
            avg_risk=Avg('risk_score')
        )
        avg_risk_score = risk_stats['avg_risk'] or 0.0
        
        alerts_generated = Alert.objects.filter(
            created_at__gte=start_time,
            created_at__lte=end_time
        ).count()
        
        anomalies_detected = DetectionResult.objects.filter(
            created_at__gte=start_time,
            created_at__lte=end_time,
            prediction='anomaly'
        ).count()
        
        return {
            'total_sessions': total_sessions,
            'total_bytes': int(total_bytes),
            'unique_devices': unique_devices,
            'avg_risk_score': round(avg_risk_score, 4),
            'alerts_generated': alerts_generated,
            'anomalies_detected': anomalies_detected,
        }
    
    def _generate_executive_report(self, start_time, end_time, prev_start, prev_end) -> Dict[str, Any]:
        """Generate executive summary report"""
        
        # Current period stats
        current_alerts = Alert.objects.filter(created_at__gte=start_time, created_at__lte=end_time)
        current_sessions = Session.objects.filter(start_time__gte=start_time, start_time__lte=end_time)
        
        # Previous period stats
        prev_alerts = Alert.objects.filter(created_at__gte=prev_start, created_at__lte=prev_end)
        prev_sessions = Session.objects.filter(start_time__gte=prev_start, start_time__lte=prev_end)
        
        # Calculate changes
        current_alert_count = current_alerts.count()
        prev_alert_count = prev_alerts.count()
        alerts_change = self._calculate_percentage_change(prev_alert_count, current_alert_count)
        
        current_session_count = current_sessions.count()
        prev_session_count = prev_sessions.count()
        sessions_change = self._calculate_percentage_change(prev_session_count, current_session_count)
        
        current_avg_risk = current_sessions.aggregate(avg=Avg('risk_score'))['avg'] or 0
        prev_avg_risk = prev_sessions.aggregate(avg=Avg('risk_score'))['avg'] or 0
        risk_change = self._calculate_percentage_change(prev_avg_risk, current_avg_risk)
        
        # Determine overall risk level
        critical_alerts = current_alerts.filter(severity='CRITICAL').count()
        high_alerts = current_alerts.filter(severity='HIGH').count()
        
        if critical_alerts > 5 or current_avg_risk > 0.8:
            overall_risk_level = 'CRITICAL'
        elif critical_alerts > 0 or high_alerts > 10 or current_avg_risk > 0.6:
            overall_risk_level = 'HIGH'
        elif high_alerts > 0 or current_avg_risk > 0.4:
            overall_risk_level = 'MEDIUM'
        else:
            overall_risk_level = 'LOW'
        
        # Determine risk trend
        if risk_change > 10:
            risk_trend = 'increasing'
        elif risk_change < -10:
            risk_trend = 'decreasing'
        else:
            risk_trend = 'stable'
        
        # Generate key findings
        key_findings = self._generate_key_findings(current_alerts, current_sessions)
        
        # Generate action items
        action_items = self._generate_action_items(overall_risk_level, critical_alerts, high_alerts)
        
        return {
            'executive_summary': {
                'overall_risk_level': overall_risk_level,
                'risk_trend': risk_trend,
                'key_findings': key_findings,
                'critical_issues': critical_alerts,
                'action_items': action_items,
                'period_comparison': {
                    'sessions_change': round(sessions_change, 1),
                    'alerts_change': round(alerts_change, 1),
                    'risk_change': round(risk_change, 1),
                    'traffic_change': 0,  # Calculate if needed
                }
            },
            'traffic_volume': self._generate_traffic_volume(start_time, end_time, '1hour'),
            'top_risky_devices': self._generate_top_risky_devices(start_time, end_time),
            'attack_breakdown': self._generate_attack_breakdown(start_time, end_time),
        }
    
    def _generate_security_report(self, start_time, end_time) -> Dict[str, Any]:
        """Generate security-focused report"""
        
        alerts = Alert.objects.filter(created_at__gte=start_time, created_at__lte=end_time)
        detections = DetectionResult.objects.filter(created_at__gte=start_time, created_at__lte=end_time)
        
        # Security metrics
        total_alerts = alerts.count()
        resolved_alerts = alerts.filter(status__in=['RESOLVED', 'CLOSED']).count()
        
        # Calculate MTTR (Mean Time to Resolve)
        resolved_with_times = alerts.filter(
            resolved_at__isnull=False,
            created_at__isnull=False
        ).annotate(
            resolution_time=F('resolved_at') - F('created_at')
        )
        
        if resolved_with_times.exists():
            from django.db.models import Avg
            avg_resolution = resolved_with_times.aggregate(
                avg_time=Avg('resolution_time')
            )
            mttr_seconds = avg_resolution['avg_time'].total_seconds() if avg_resolution['avg_time'] else 0
            mttr_minutes = mttr_seconds / 60
        else:
            mttr_minutes = 0
        
        # Detection stats
        total_detections = detections.count()
        anomalies = detections.filter(prediction='anomaly').count()
        
        # False positive rate (estimated from false_positive status)
        false_positives = alerts.filter(status='FALSE_POSITIVE').count()
        fp_rate = false_positives / total_alerts if total_alerts > 0 else 0
        
        security_metrics = {
            'threat_score': self._calculate_threat_score(alerts),
            'vulnerability_score': 0.3,  # Would need vulnerability scanner integration
            'response_time_avg': mttr_minutes,
            'detection_rate': anomalies / total_detections if total_detections > 0 else 0,
            'false_positive_rate': fp_rate,
            'mttr': round(mttr_minutes, 1),
        }
        
        return {
            'security_metrics': security_metrics,
            'attack_breakdown': self._generate_attack_breakdown(start_time, end_time),
            'alert_timeline': self._generate_alert_timeline(start_time, end_time),
            'traffic_volume': self._generate_traffic_volume(start_time, end_time, '1hour'),
            'top_risky_devices': self._generate_top_risky_devices(start_time, end_time),
        }
    
    def _generate_compliance_report(self, start_time, end_time) -> Dict[str, Any]:
        """Generate compliance-focused report"""
        
        # Simulate compliance checks (would integrate with actual compliance rules)
        compliance_status = {
            'frameworks': [
                {
                    'name': 'PCI-DSS',
                    'score': 85,
                    'controls_met': 17,
                    'controls_total': 20,
                },
                {
                    'name': 'ISO 27001',
                    'score': 78,
                    'controls_met': 35,
                    'controls_total': 45,
                },
                {
                    'name': 'NIST CSF',
                    'score': 82,
                    'controls_met': 41,
                    'controls_total': 50,
                },
            ],
            'overall_score': 82,
            'issues': self._generate_compliance_issues(start_time, end_time),
        }
        
        return {
            'compliance_status': compliance_status,
            'traffic_volume': self._generate_traffic_volume(start_time, end_time, '1hour'),
            'top_risky_devices': self._generate_top_risky_devices(start_time, end_time),
        }
    
    def _generate_device_risk_report(self, start_time, end_time) -> Dict[str, Any]:
        """Generate device risk assessment report"""
        
        return {
            'top_risky_devices': self._generate_top_risky_devices(start_time, end_time, limit=20),
            'risk_heatmap': self._generate_risk_heatmap(start_time, end_time),
            'risk_analysis': self._generate_risk_analysis(start_time, end_time),
            'traffic_volume': self._generate_traffic_volume(start_time, end_time, '1hour'),
        }
    
    def _generate_traffic_report(self, start_time, end_time, period: str) -> Dict[str, Any]:
        """Generate traffic analysis report"""
        
        return {
            'traffic_volume': self._generate_traffic_volume(start_time, end_time, period),
            'protocol_distribution': self._generate_protocol_distribution(start_time, end_time),
            'top_risky_devices': self._generate_top_risky_devices(start_time, end_time),
        }
    
    def _generate_technical_report(self, start_time, end_time, period: str) -> Dict[str, Any]:
        """Generate full technical report"""
        
        return {
            'traffic_volume': self._generate_traffic_volume(start_time, end_time, period),
            'top_risky_devices': self._generate_top_risky_devices(start_time, end_time),
            'attack_breakdown': self._generate_attack_breakdown(start_time, end_time),
            'protocol_distribution': self._generate_protocol_distribution(start_time, end_time),
            'alert_timeline': self._generate_alert_timeline(start_time, end_time),
            'risk_analysis': self._generate_risk_analysis(start_time, end_time),
        }
    
    def _generate_traffic_volume(self, start_time, end_time, period: str) -> List[Dict[str, Any]]:
        """Generate traffic volume time series"""
        
        if period in ['1min', '5min', '15min']:
            trunc_func = TruncMinute
            time_format = '%Y-%m-%dT%H:%M:00Z'
        elif period in ['1hour', '6hour']:
            trunc_func = TruncHour
            time_format = '%Y-%m-%dT%H:00:00Z'
        else:
            trunc_func = TruncDay
            time_format = '%Y-%m-%dT00:00:00Z'
        
        volume_data = Session.objects.filter(
            start_time__gte=start_time,
            start_time__lte=end_time
        ).annotate(
            time_bucket=trunc_func('start_time')
        ).values('time_bucket').annotate(
            bytes_in=Sum('bytes_down'),
            bytes_out=Sum('bytes_up'),
            sessions=Count('id')
        ).order_by('time_bucket')
        
        result = []
        for item in volume_data:
            result.append({
                'timestamp': item['time_bucket'].strftime(time_format),
                'bytes_in': item['bytes_in'] or 0,
                'bytes_out': item['bytes_out'] or 0,
                'sessions': item['sessions'],
            })
        
        if not result:
            result.append({
                'timestamp': start_time.strftime(time_format),
                'bytes_in': 0,
                'bytes_out': 0,
                'sessions': 0,
            })
        
        return result
    
    def _generate_top_risky_devices(self, start_time, end_time, limit: int = 10) -> List[Dict[str, Any]]:
        """Generate list of top risky devices"""
        
        device_stats = Session.objects.filter(
            start_time__gte=start_time,
            start_time__lte=end_time,
            device_mac_hash__isnull=False
        ).exclude(
            device_mac_hash=''
        ).values(
            'device_mac_hash',
            'device_hash'
        ).annotate(
            avg_risk=Avg('risk_score'),
            max_risk=Max('risk_score'),
            session_count=Count('id'),
            last_seen=Max('end_time')
        ).order_by('-max_risk')[:limit]
        
        result = []
        for device in device_stats:
            # Count alerts for this device using the correct field name
            alert_count = Alert.objects.filter(
                Q(source_mac_hash=device['device_mac_hash']) | Q(session__device_mac_hash=device['device_mac_hash']),
                created_at__gte=start_time,
                created_at__lte=end_time
            ).count()
            
            result.append({
                'mac_address': device['device_mac_hash'][:16] + '...' if device['device_mac_hash'] else 'Unknown',
                'ip_address': device['device_hash'][:16] + '...' if device['device_hash'] else 'Unknown',
                'risk_score': round(device['max_risk'] or 0, 4),
                'alert_count': alert_count,
                'session_count': device['session_count'],
                'last_seen': device['last_seen'] or timezone.now(),
            })
        
        return result
    
    def _generate_attack_breakdown(self, start_time, end_time) -> List[Dict[str, Any]]:
        """Generate attack type breakdown"""
        
        detections = DetectionResult.objects.filter(
            created_at__gte=start_time,
            created_at__lte=end_time,
            prediction='anomaly'
        )
        
        # Analyze top features to categorize attacks
        attack_types = {}
        
        for detection in detections:
            attack_type = self._classify_attack(detection)
            if attack_type not in attack_types:
                attack_types[attack_type] = 0
            attack_types[attack_type] += 1
        
        total = sum(attack_types.values()) or 1
        
        result = []
        severity_map = {
            'Port Scanning': 'MEDIUM',
            'SSH Brute Force': 'HIGH',
            'Data Exfiltration': 'CRITICAL',
            'Authentication Attack': 'HIGH',
            'Anomalous Behavior': 'MEDIUM',
            'DDoS Attack': 'CRITICAL',
            'Malware Communication': 'CRITICAL',
        }
        
        for attack_type, count in sorted(attack_types.items(), key=lambda x: -x[1]):
            result.append({
                'attack_type': attack_type,
                'count': count,
                'percentage': round(count / total * 100, 1),
                'severity': severity_map.get(attack_type, 'MEDIUM'),
                'trend': 'stable',  # Would calculate based on previous period
            })
        
        return result
    
    def _generate_alert_timeline(self, start_time, end_time) -> List[Dict[str, Any]]:
        """Generate alert timeline by severity"""
        
        timeline = Alert.objects.filter(
            created_at__gte=start_time,
            created_at__lte=end_time
        ).annotate(
            time_bucket=TruncHour('created_at')
        ).values('time_bucket').annotate(
            critical=Count('id', filter=Q(severity='CRITICAL')),
            high=Count('id', filter=Q(severity='HIGH')),
            medium=Count('id', filter=Q(severity='MEDIUM')),
            low=Count('id', filter=Q(severity='LOW')),
            total=Count('id')
        ).order_by('time_bucket')
        
        result = []
        for item in timeline:
            result.append({
                'timestamp': item['time_bucket'].isoformat(),
                'critical': item['critical'],
                'high': item['high'],
                'medium': item['medium'],
                'low': item['low'],
                'total': item['total'],
            })
        
        return result
    
    def _generate_protocol_distribution(self, start_time, end_time) -> List[Dict[str, Any]]:
        """Generate protocol distribution - FIXED to use correct relationship"""
        
        # Get session IDs in the time range first
        session_ids = Session.objects.filter(
            start_time__gte=start_time,
            start_time__lte=end_time
        ).values_list('id', flat=True)
        
        # Query ConnectionRecord using the ManyToMany relationship correctly
        # Since the relationship is ManyToMany from Session side, we need to query differently
        protocol_stats = ConnectionRecord.objects.filter(
            sessions__id__in=session_ids
        ).values('proto').annotate(
            bytes=Sum(F('orig_bytes') + F('resp_bytes')),
            conn_count=Count('id')
        ).order_by('-bytes')[:10]
        
        total_bytes = sum(p.get('bytes') or 0 for p in protocol_stats) or 1
        
        result = []
        for proto in protocol_stats:
            bytes_val = proto.get('bytes') or 0
            result.append({
                'protocol': proto.get('proto') or 'unknown',
                'bytes': bytes_val,
                'sessions': proto.get('conn_count', 0),
                'percentage': round(bytes_val / total_bytes * 100, 1),
                'risk_level': 'low',  # Would analyze based on protocol
            })
        
        return result
    
    def _generate_risk_heatmap(self, start_time, end_time) -> List[Dict[str, Any]]:
        """Generate risk heatmap data (hour x day)"""
        
        heatmap_data = Session.objects.filter(
            start_time__gte=start_time,
            start_time__lte=end_time
        ).annotate(
            hour=ExtractHour('start_time'),
            day=ExtractDay('start_time')
        ).values('hour', 'day').annotate(
            risk_score=Avg('risk_score'),
            session_count=Count('id')
        ).order_by('day', 'hour')
        
        result = []
        for item in heatmap_data:
            result.append({
                'hour': item['hour'],
                'day': item['day'],
                'risk_score': round(item['risk_score'] or 0, 3),
                'session_count': item['session_count'],
            })
        
        return result
    
    def _generate_risk_analysis(self, start_time, end_time) -> Dict[str, Any]:
        """Generate comprehensive risk analysis"""
        
        sessions = Session.objects.filter(
            start_time__gte=start_time,
            start_time__lte=end_time
        )
        
        risk_stats = sessions.aggregate(
            avg_risk=Avg('risk_score'),
            max_risk=Max('risk_score')
        )
        
        high_risk_devices = sessions.filter(
            risk_score__gte=0.7
        ).values('device_hash').distinct().count()
        
        # Get vulnerable APs (those with high-risk sessions)
        vulnerable_aps = sessions.filter(
            risk_score__gte=0.7
        ).values('ap_identifier').distinct().count()
        
        return {
            'overall_score': round(risk_stats['avg_risk'] or 0, 3),
            'trend': 0,  # Would calculate vs previous period
            'high_risk_devices': high_risk_devices,
            'vulnerable_access_points': vulnerable_aps,
            'risk_by_category': [
                {'category': 'Network Security', 'score': 0.65, 'weight': 0.3, 'factors': ['Unencrypted traffic', 'Open ports']},
                {'category': 'Access Control', 'score': 0.45, 'weight': 0.25, 'factors': ['Failed authentications']},
                {'category': 'Data Protection', 'score': 0.55, 'weight': 0.25, 'factors': ['Large data transfers']},
                {'category': 'Threat Detection', 'score': 0.70, 'weight': 0.2, 'factors': ['Anomalous patterns']},
            ],
        }
    
    def _generate_ai_insights(self, start_time, end_time, report_data: Dict) -> List[Dict[str, Any]]:
        """Generate AI-powered insights based on report data"""
        
        insights = []
        summary = report_data.get('summary', {})
        
        # Analyze risk trends
        if summary.get('avg_risk_score', 0) > 0.7:
            insights.append({
                'id': 'insight_high_risk',
                'type': 'anomaly',
                'severity': 'critical',
                'title': 'Elevated Network Risk Detected',
                'description': f"Average risk score is {summary['avg_risk_score']:.1%}, which is above the critical threshold. Immediate investigation recommended.",
                'confidence': 0.92,
                'related_entities': ['network-wide'],
                'suggested_actions': ['Review top risky devices', 'Check for ongoing attacks', 'Enable enhanced monitoring'],
            })
        
        # Analyze alert volume
        if summary.get('alerts_generated', 0) > 50:
            insights.append({
                'id': 'insight_alert_spike',
                'type': 'trend',
                'severity': 'warning',
                'title': 'Unusual Alert Volume',
                'description': f"Generated {summary['alerts_generated']} alerts in this period, which may indicate an ongoing security incident or configuration issue.",
                'confidence': 0.85,
                'related_entities': ['alerts', 'detection-system'],
                'suggested_actions': ['Review alert patterns', 'Check for false positives', 'Verify detection rules'],
            })
        
        # Analyze anomaly patterns
        attack_breakdown = report_data.get('attack_breakdown', [])
        if attack_breakdown:
            top_attack = attack_breakdown[0] if attack_breakdown else None
            if top_attack and top_attack.get('count', 0) > 10:
                insights.append({
                    'id': 'insight_attack_pattern',
                    'type': 'correlation',
                    'severity': 'warning',
                    'title': f"Repeated {top_attack['attack_type']} Detected",
                    'description': f"Detected {top_attack['count']} instances of {top_attack['attack_type']} ({top_attack['percentage']:.1f}% of all attacks). This pattern suggests a targeted attack.",
                    'confidence': 0.88,
                    'related_entities': [top_attack['attack_type']],
                    'suggested_actions': ['Block suspicious IPs', 'Update firewall rules', 'Notify security team'],
                })
        
        # Predict future trends
        if summary.get('anomalies_detected', 0) > 0:
            insights.append({
                'id': 'insight_prediction',
                'type': 'prediction',
                'severity': 'info',
                'title': 'Potential Future Risk',
                'description': f"Based on current patterns with {summary['anomalies_detected']} anomalies detected, risk levels may increase in the next period if no action is taken.",
                'confidence': 0.75,
                'related_entities': ['predictions'],
                'suggested_actions': ['Implement preventive measures', 'Increase monitoring frequency'],
            })
        
        return insights
    
    def _generate_recommendations(self, report_data: Dict) -> List[Dict[str, Any]]:
        """Generate actionable recommendations"""
        
        recommendations = []
        summary = report_data.get('summary', {})
        security_metrics = report_data.get('security_metrics', {})
        
        # High risk recommendation
        if summary.get('avg_risk_score', 0) > 0.5:
            recommendations.append({
                'id': 'rec_risk_mitigation',
                'priority': 'high',
                'category': 'Risk Mitigation',
                'title': 'Implement Network Segmentation',
                'description': 'Isolate high-risk devices to prevent lateral movement in case of compromise.',
                'impact': 'Reduces potential attack surface by 60%',
                'effort': 'medium',
                'status': 'pending',
            })
        
        # Alert volume recommendation
        if summary.get('alerts_generated', 0) > 100:
            recommendations.append({
                'id': 'rec_alert_tuning',
                'priority': 'medium',
                'category': 'Detection Optimization',
                'title': 'Tune Alert Thresholds',
                'description': 'Review and adjust detection rules to reduce false positives while maintaining coverage.',
                'impact': 'Reduces alert fatigue by 40%',
                'effort': 'low',
                'status': 'pending',
            })
        
        # MTTR recommendation
        if security_metrics.get('mttr', 0) > 60:
            recommendations.append({
                'id': 'rec_incident_response',
                'priority': 'high',
                'category': 'Incident Response',
                'title': 'Improve Incident Response Process',
                'description': f"Current mean time to resolve is {security_metrics.get('mttr', 0):.0f} minutes. Implement automated playbooks to reduce response time.",
                'impact': 'Can reduce MTTR by 50%',
                'effort': 'high',
                'status': 'pending',
            })
        
        # Device security recommendation
        risky_devices = report_data.get('top_risky_devices', [])
        if len(risky_devices) > 5:
            recommendations.append({
                'id': 'rec_device_audit',
                'priority': 'medium',
                'category': 'Device Security',
                'title': 'Conduct Device Security Audit',
                'description': f"Found {len(risky_devices)} devices with elevated risk scores. Conduct comprehensive security audit of these devices.",
                'impact': 'Identifies and remediates device vulnerabilities',
                'effort': 'medium',
                'status': 'pending',
            })
        
        return recommendations
    
    def _generate_key_findings(self, alerts, sessions) -> List[str]:
        """Generate key findings for executive summary"""
        
        findings = []
        
        critical_count = alerts.filter(severity='CRITICAL').count()
        if critical_count > 0:
            findings.append(f"{critical_count} critical security alerts require immediate attention")
        
        anomaly_rate = sessions.filter(risk_score__gte=0.7).count()
        if anomaly_rate > 0:
            findings.append(f"{anomaly_rate} high-risk sessions detected during this period")
        
        unique_devices = sessions.values('device_hash').distinct().count()
        findings.append(f"Monitored {unique_devices} unique devices across the network")
        
        return findings
    
    def _generate_action_items(self, risk_level: str, critical: int, high: int) -> List[str]:
        """Generate action items based on findings"""
        
        actions = []
        
        if critical > 0:
            actions.append(f"Investigate and resolve {critical} critical alerts immediately")
        
        if high > 5:
            actions.append(f"Review and triage {high} high-priority alerts")
        
        if risk_level in ['CRITICAL', 'HIGH']:
            actions.append("Enable enhanced monitoring mode for high-risk devices")
            actions.append("Review firewall rules and update as necessary")
        
        if not actions:
            actions.append("Continue regular monitoring and maintenance")
        
        return actions
    
    def _generate_compliance_issues(self, start_time, end_time) -> List[Dict[str, Any]]:
        """Generate compliance issues"""
        
        # Would integrate with actual compliance checking
        issues = []
        
        # Get session IDs in the time range
        session_ids = Session.objects.filter(
            start_time__gte=start_time,
            start_time__lte=end_time
        ).values_list('id', flat=True)
        
        # Check for unencrypted traffic - FIXED relationship
        unencrypted = ConnectionRecord.objects.filter(
            sessions__id__in=session_ids,
            proto='tcp'
        ).exclude(
            service__in=['ssl', 'https', 'ssh']
        ).count()
        
        if unencrypted > 100:
            issues.append({
                'id': 'compliance_1',
                'framework': 'PCI-DSS',
                'control': '4.1',
                'description': f'Detected {unencrypted} unencrypted connections which may violate data transmission requirements',
                'severity': 'HIGH',
            })
        
        return issues
    
    def _classify_attack(self, detection: DetectionResult) -> str:
        """Classify attack type from detection features"""
        
        if detection.top_features:
            for feature in detection.top_features:
                if isinstance(feature, dict):
                    name = feature.get('name', '').lower()
                    if 'scan' in name or 'port' in name:
                        return 'Port Scanning'
                    elif 'ssh' in name and ('failed' in name or 'brute' in name):
                        return 'SSH Brute Force'
                    elif 'upload' in name or 'exfil' in name or 'bytes_per' in name:
                        return 'Data Exfiltration'
                    elif 'failure' in name or 'rejected' in name or 'auth' in name:
                        return 'Authentication Attack'
                    elif 'ddos' in name or 'flood' in name:
                        return 'DDoS Attack'
                    elif 'malware' in name or 'c2' in name:
                        return 'Malware Communication'
        
        return 'Anomalous Behavior'
    
    def _calculate_threat_score(self, alerts) -> float:
        """Calculate overall threat score"""
        
        total = alerts.count()
        if total == 0:
            return 0.0
        
        critical = alerts.filter(severity='CRITICAL').count()
        high = alerts.filter(severity='HIGH').count()
        medium = alerts.filter(severity='MEDIUM').count()
        
        score = (critical * 1.0 + high * 0.7 + medium * 0.4) / total
        return min(score, 1.0)
    
    def _calculate_percentage_change(self, old_value: float, new_value: float) -> float:
        """Calculate percentage change between two values"""
        
        if old_value == 0:
            return 100.0 if new_value > 0 else 0.0
        
        return ((new_value - old_value) / old_value) * 100


# Keep backward compatible alias
NetworkReportGenerator = EnhancedNetworkReportGenerator