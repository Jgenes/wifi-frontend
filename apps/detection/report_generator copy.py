# apps/detection/report_generator.py

import logging
from datetime import timedelta
from typing import Dict, List, Any
from django.utils import timezone
from django.db.models import Count, Sum, Avg, Max, Q
from django.db.models.functions import TruncHour, TruncMinute

from apps.analysis.models import Session
from apps.detection.models import Alert, DetectionResult

logger = logging.getLogger(__name__)


class NetworkReportGenerator:
    """
    Generate network analysis reports
    """
    
    PERIOD_TIMEDELTAS = {
        '1min': timedelta(minutes=1),
        '5min': timedelta(minutes=5),
        '15min': timedelta(minutes=15),
        '1hour': timedelta(hours=1),
        '24hour': timedelta(hours=24),
    }
    
    def __init__(self):
        self.now = timezone.now()
    
    def generate_report(self, period: str) -> Dict[str, Any]:
        """
        Generate a complete network report for the given period
        
        Args:
            period: One of '1min', '5min', '15min', '1hour', '24hour'
            
        Returns:
            Dictionary with report data
        """
        logger.info(f"Generating network report for period: {period}")
        
        if period not in self.PERIOD_TIMEDELTAS:
            raise ValueError(f"Invalid period: {period}")
        
        # Calculate time range
        delta = self.PERIOD_TIMEDELTAS[period]
        start_time = self.now - delta
        end_time = self.now
        
        # Generate report sections
        summary = self._generate_summary(start_time, end_time)
        traffic_volume = self._generate_traffic_volume(start_time, end_time, period)
        top_risky_devices = self._generate_top_risky_devices(start_time, end_time)
        
        return {
            'period': period,
            'generated_at': self.now,
            'summary': summary,
            'traffic_volume': traffic_volume,
            'top_risky_devices': top_risky_devices,
        }
    
    def _generate_summary(self, start_time, end_time) -> Dict[str, Any]:
        """Generate summary statistics"""
        sessions = Session.objects.filter(
            start_time__gte=start_time,
            start_time__lte=end_time
        )
        
        # Basic counts
        total_sessions = sessions.count()
        unique_devices = sessions.values('device_hash').distinct().count()
        
        # Traffic stats
        traffic_stats = sessions.aggregate(
            total_bytes=Sum('bytes_up') + Sum('bytes_down')
        )
        total_bytes = traffic_stats['total_bytes'] or 0
        
        # Risk stats
        risk_stats = sessions.filter(
            risk_score__isnull=False
        ).aggregate(
            avg_risk=Avg('risk_score')
        )
        avg_risk_score = risk_stats['avg_risk'] or 0.0
        
        # Alerts
        alerts_generated = Alert.objects.filter(
            created_at__gte=start_time,
            created_at__lte=end_time
        ).count()
        
        # Anomalies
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
    
    def _generate_traffic_volume(
        self,
        start_time,
        end_time,
        period: str
    ) -> List[Dict[str, Any]]:
        """Generate traffic volume time series"""
        
        # Determine granularity based on period
        if period in ['1min', '5min', '15min']:
            trunc_func = TruncMinute
            time_format = '%Y-%m-%d %H:%M'
        else:
            trunc_func = TruncHour
            time_format = '%Y-%m-%d %H:00'
        
        # Aggregate by time buckets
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
        
        # Format results
        result = []
        for item in volume_data:
            result.append({
                'timestamp': item['time_bucket'].strftime(time_format),
                'bytes_in': item['bytes_in'] or 0,
                'bytes_out': item['bytes_out'] or 0,
                'sessions': item['sessions'],
            })
        
        # Fill gaps if needed
        if not result:
            # Return empty data point
            result.append({
                'timestamp': start_time.strftime(time_format),
                'bytes_in': 0,
                'bytes_out': 0,
                'sessions': 0,
            })
        
        return result
    
    def _generate_top_risky_devices(
        self,
        start_time,
        end_time,
        limit: int = 10
    ) -> List[Dict[str, Any]]:
        """Generate list of top risky devices"""
        
        # Get sessions grouped by device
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
            # Count alerts for this device
            alert_count = Alert.objects.filter(
                session__device_mac_hash=device['device_mac_hash'],
                created_at__gte=start_time,
                created_at__lte=end_time
            ).count()
            
            result.append({
                'mac_address': device['device_mac_hash'][:16] + '...',  # Truncate for display
                'ip_address': device['device_hash'][:16] + '...',  # Truncate for display
                'risk_score': round(device['max_risk'] or 0, 4),
                'alert_count': alert_count,
                'session_count': device['session_count'],
                'last_seen': device['last_seen'] or timezone.now(),
            })
        
        return result