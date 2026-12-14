"""
Risk scoring engine for WiFi threat detection
Implements FR-13: Assign risk score to sessions/flows
"""
import logging
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field
from enum import Enum
import numpy as np
from django.conf import settings

logger = logging.getLogger(__name__)


class RiskLevel(Enum):
    """Risk level classifications"""
    LOW = 'LOW'
    MEDIUM = 'MEDIUM'
    HIGH = 'HIGH'
    CRITICAL = 'CRITICAL'


@dataclass
class RiskAssessment:
    """Container for risk assessment results"""
    risk_score: float
    risk_level: RiskLevel
    confidence: float
    contributing_factors: List[Dict[str, Any]] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    indicators: Dict[str, Any] = field(default_factory=dict)


class RiskScorer:
    """
    Risk scoring engine for WiFi threat detection
    
    Implements FR-13: Assign risk score to each analyzed session or flow
    and classify according to configurable thresholds
    """
    
    # Default thresholds
    DEFAULT_THRESHOLDS = {
        'LOW': 0.3,
        'MEDIUM': 0.5,
        'HIGH': 0.7,
        'CRITICAL': 0.9,
    }
    
    # Weights for different risk components
    RISK_WEIGHTS = {
        'anomaly_score': 0.40,
        'behavioral_risk': 0.25,
        'pattern_risk': 0.20,
        'threat_intel': 0.15,
    }
    
    # Suspicious indicators
    SUSPICIOUS_PORTS = {22, 23, 3389, 5900, 445, 135, 139, 1433, 3306, 5432}
    SCAN_THRESHOLD = 50
    HIGH_FAILURE_RATE = 0.5
    
    def __init__(self):
        """Initialize risk scorer with configured thresholds"""
        self.thresholds = getattr(settings, 'RISK_SCORE_THRESHOLDS', self.DEFAULT_THRESHOLDS)
    
    def calculate_risk_score(
        self,
        anomaly_score: float,
        features: Dict[str, Any],
        threat_intel_matches: List[Dict] = None
    ) -> RiskAssessment:
        """
        Calculate comprehensive risk score
        
        Args:
            anomaly_score: Raw anomaly score from ML model (0-1, higher = more anomalous)
            features: Extracted features dict
            threat_intel_matches: Any threat intelligence matches
            
        Returns:
            RiskAssessment with score, level, and details
        """
        contributing_factors = []
        indicators = {}
        
        # 1. Anomaly score component
        anomaly_component = anomaly_score * self.RISK_WEIGHTS['anomaly_score']
        contributing_factors.append({
            'factor': 'anomaly_score',
            'value': round(anomaly_score, 4),
            'weighted_contribution': round(anomaly_component, 4),
            'description': f'ML model anomaly score: {anomaly_score:.2%}'
        })
        indicators['anomaly_score'] = anomaly_score
        
        # 2. Behavioral risk component
        behavioral_score, behavioral_factors = self._calculate_behavioral_risk(features)
        behavioral_component = behavioral_score * self.RISK_WEIGHTS['behavioral_risk']
        contributing_factors.append({
            'factor': 'behavioral_risk',
            'value': round(behavioral_score, 4),
            'weighted_contribution': round(behavioral_component, 4),
            'details': behavioral_factors
        })
        indicators['behavioral_risk'] = behavioral_score
        
        # 3. Pattern risk component
        pattern_score, pattern_factors = self._calculate_pattern_risk(features)
        pattern_component = pattern_score * self.RISK_WEIGHTS['pattern_risk']
        contributing_factors.append({
            'factor': 'pattern_risk',
            'value': round(pattern_score, 4),
            'weighted_contribution': round(pattern_component, 4),
            'details': pattern_factors
        })
        indicators['pattern_risk'] = pattern_score
        
        # 4. Threat intelligence component
        threat_score = self._calculate_threat_intel_score(threat_intel_matches or [])
        threat_component = threat_score * self.RISK_WEIGHTS['threat_intel']
        if threat_intel_matches:
            contributing_factors.append({
                'factor': 'threat_intelligence',
                'value': round(threat_score, 4),
                'weighted_contribution': round(threat_component, 4),
                'matches': len(threat_intel_matches)
            })
        indicators['threat_intel'] = threat_score
        
        # Calculate final risk score
        final_score = (
            anomaly_component +
            behavioral_component +
            pattern_component +
            threat_component
        )
        
        # Normalize to 0-1 range
        final_score = min(max(final_score, 0.0), 1.0)
        
        # Determine risk level
        risk_level = self._determine_risk_level(final_score)
        
        # Calculate confidence
        confidence = self._calculate_confidence(features)
        
        # Generate recommendations
        recommendations = self._generate_recommendations(
            risk_level, contributing_factors, features
        )
        
        return RiskAssessment(
            risk_score=round(final_score, 4),
            risk_level=risk_level,
            confidence=round(confidence, 4),
            contributing_factors=contributing_factors,
            recommendations=recommendations,
            indicators=indicators
        )
    
    def _calculate_behavioral_risk(
        self,
        features: Dict[str, Any]
    ) -> Tuple[float, List[Dict]]:
        """Calculate risk based on behavioral patterns"""
        risk_factors = []
        total_risk = 0.0
        factor_count = 0
        
        # High connection failure rate
        successful = features.get('successful_connections', 0)
        failed = features.get('failed_connections', 0)
        total_conns = successful + failed
        
        if total_conns > 0:
            failure_rate = failed / total_conns
            if failure_rate > self.HIGH_FAILURE_RATE:
                factor_score = min(failure_rate, 1.0)
                total_risk += factor_score
                risk_factors.append({
                    'indicator': 'high_connection_failure_rate',
                    'value': round(failure_rate, 4),
                    'risk_contribution': round(factor_score, 4),
                    'threshold': self.HIGH_FAILURE_RATE
                })
            factor_count += 1
        
        # Unusual time of day
        time_of_day = features.get('time_of_day', 12)
        if 0 <= time_of_day < 6:  # Late night activity
            factor_score = 0.3 + (6 - time_of_day) * 0.05
            total_risk += factor_score
            risk_factors.append({
                'indicator': 'unusual_time_activity',
                'value': time_of_day,
                'risk_contribution': round(factor_score, 4)
            })
        factor_count += 1
        
        # High data transfer rate
        bytes_per_second = features.get('bytes_per_second', 0)
        if bytes_per_second > 1_000_000:  # > 1 MB/s
            factor_score = min(bytes_per_second / 10_000_000, 1.0)
            total_risk += factor_score
            risk_factors.append({
                'indicator': 'high_data_transfer_rate',
                'value': round(bytes_per_second, 2),
                'risk_contribution': round(factor_score, 4)
            })
        factor_count += 1
        
        # Heavily skewed upload ratio (potential exfiltration)
        upload_ratio = features.get('upload_download_ratio', 0.5)
        if upload_ratio > 0.8:
            factor_score = (upload_ratio - 0.5) * 2
            total_risk += factor_score
            risk_factors.append({
                'indicator': 'high_upload_ratio',
                'value': round(upload_ratio, 4),
                'risk_contribution': round(factor_score, 4),
                'description': 'Potential data exfiltration'
            })
        factor_count += 1
        
        behavioral_score = total_risk / max(factor_count, 1)
        return min(behavioral_score, 1.0), risk_factors
    
    def _calculate_pattern_risk(
        self,
        features: Dict[str, Any]
    ) -> Tuple[float, List[Dict]]:
        """Calculate risk based on connection patterns"""
        risk_factors = []
        total_risk = 0.0
        factor_count = 0
        
        # Port scanning detection
        unique_dest_ports = features.get('unique_dest_ports', 0)
        if unique_dest_ports > self.SCAN_THRESHOLD:
            factor_score = min(unique_dest_ports / 100, 1.0)
            total_risk += factor_score
            risk_factors.append({
                'indicator': 'potential_port_scan',
                'value': unique_dest_ports,
                'risk_contribution': round(factor_score, 4),
                'threshold': self.SCAN_THRESHOLD
            })
        factor_count += 1
        
        # Host scanning detection
        unique_dest_ips = features.get('unique_dest_ips', 0)
        if unique_dest_ips > self.SCAN_THRESHOLD:
            factor_score = min(unique_dest_ips / 100, 1.0)
            total_risk += factor_score
            risk_factors.append({
                'indicator': 'potential_host_scan',
                'value': unique_dest_ips,
                'risk_contribution': round(factor_score, 4),
                'threshold': self.SCAN_THRESHOLD
            })
        factor_count += 1
        
        # High connection rate
        connection_rate = features.get('connection_rate', 0)
        if connection_rate > 10:
            factor_score = min(connection_rate / 50, 1.0)
            total_risk += factor_score
            risk_factors.append({
                'indicator': 'high_connection_rate',
                'value': round(connection_rate, 2),
                'risk_contribution': round(factor_score, 4)
            })
        factor_count += 1
        
        # High SSH activity
        ssh_count = features.get('ssh_count', 0)
        if ssh_count > 20:
            factor_score = min(ssh_count / 100, 0.7)
            total_risk += factor_score
            risk_factors.append({
                'indicator': 'high_ssh_activity',
                'value': ssh_count,
                'risk_contribution': round(factor_score, 4)
            })
        factor_count += 1
        
        # Low success ratio
        success_ratio = features.get('success_ratio', 1.0)
        if success_ratio < 0.5:
            factor_score = 1.0 - success_ratio
            total_risk += factor_score
            risk_factors.append({
                'indicator': 'low_connection_success_ratio',
                'value': round(success_ratio, 4),
                'risk_contribution': round(factor_score, 4)
            })
        factor_count += 1
        
        pattern_score = total_risk / max(factor_count, 1)
        return min(pattern_score, 1.0), risk_factors
    
    def _calculate_threat_intel_score(
        self,
        matches: List[Dict]
    ) -> float:
        """Calculate risk score from threat intelligence matches"""
        if not matches:
            return 0.0
        
        severity_scores = {
            'LOW': 0.3,
            'MEDIUM': 0.5,
            'HIGH': 0.8,
            'CRITICAL': 1.0
        }
        
        max_score = 0.0
        for match in matches:
            severity = match.get('severity', 'MEDIUM')
            score = severity_scores.get(severity, 0.5)
            max_score = max(max_score, score)
        
        return max_score
    
    def _determine_risk_level(self, score: float) -> RiskLevel:
        """Determine risk level based on score"""
        if score >= self.thresholds['CRITICAL']:
            return RiskLevel.CRITICAL
        elif score >= self.thresholds['HIGH']:
            return RiskLevel.HIGH
        elif score >= self.thresholds['MEDIUM']:
            return RiskLevel.MEDIUM
        else:
            return RiskLevel.LOW
    
    def _calculate_confidence(self, features: Dict[str, Any]) -> float:
        """Calculate confidence based on data quality"""
        expected_features = [
            'duration_seconds', 'total_bytes', 'total_packets',
            'unique_dest_ips', 'unique_dest_ports', 'successful_connections'
        ]
        
        present = sum(1 for f in expected_features if f in features and features[f] is not None)
        completeness = present / len(expected_features)
        
        total_packets = features.get('total_packets', 0)
        data_confidence = min(total_packets / 100, 1.0)
        
        return (completeness * 0.6) + (data_confidence * 0.4)
    
    def _generate_recommendations(
        self,
        risk_level: RiskLevel,
        contributing_factors: List[Dict],
        features: Dict[str, Any]
    ) -> List[str]:
        """Generate actionable recommendations"""
        recommendations = []
        
        if risk_level == RiskLevel.CRITICAL:
            recommendations.extend([
                "IMMEDIATE ACTION REQUIRED: Investigate this session immediately",
                "Consider isolating the affected device from the network",
                "Collect forensic evidence before remediation"
            ])
        elif risk_level == RiskLevel.HIGH:
            recommendations.extend([
                "Prioritize investigation within 1 hour",
                "Review related sessions from the same device"
            ])
        elif risk_level == RiskLevel.MEDIUM:
            recommendations.extend([
                "Schedule investigation within 24 hours",
                "Monitor for recurring patterns"
            ])
        
        # Factor-specific recommendations
        for factor in contributing_factors:
            if 'details' in factor:
                for detail in factor['details']:
                    indicator = detail.get('indicator', '')
                    
                    if indicator == 'potential_port_scan':
                        recommendations.append(
                            f"Possible port scanning detected ({detail['value']} unique ports). "
                            "Verify if authorized security testing."
                        )
                    elif indicator == 'potential_host_scan':
                        recommendations.append(
                            "Possible network reconnaissance. Check for compromised device."
                        )
                    elif indicator == 'high_upload_ratio':
                        recommendations.append(
                            "Unusual upload pattern - potential data exfiltration. "
                            "Review transfer destinations."
                        )
                    elif indicator == 'high_connection_failure_rate':
                        recommendations.append(
                            "High failure rate may indicate brute force attempt."
                        )
        
        return recommendations[:5]  # Limit to top 5
    
    def batch_score(
        self,
        sessions_data: List[Dict[str, Any]]
    ) -> List[RiskAssessment]:
        """Score multiple sessions efficiently"""
        return [
            self.calculate_risk_score(
                anomaly_score=data.get('anomaly_score', 0.5),
                features=data.get('features', {}),
                threat_intel_matches=data.get('threat_intel_matches')
            )
            for data in sessions_data
        ]