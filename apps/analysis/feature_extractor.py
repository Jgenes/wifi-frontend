"""
Feature extraction module for ML analysis
Implements FR-05 and FR-06
"""
import logging
import numpy as np
from datetime import datetime
from typing import Dict, List, Optional, Any
from collections import defaultdict
from django.db.models import QuerySet
from django.utils import timezone

from apps.collector.models import ConnectionRecord
from apps.analysis.models import Session, SessionFeatures, FlowFeatures

logger = logging.getLogger(__name__)


class FeatureExtractor:
    """
    Extract machine learning features from connection records
    
    Implements FR-05: Extract session and flow features including:
    - Session duration/frequency
    - Packet/byte statistics
    - Connection attempts/failures
    - Directionality/flow patterns
    - Device-access point interaction characteristics
    """
    
    VERSION = 'v1.0.0'
    
    # Feature names for the ML model (must match training)
    SESSION_FEATURE_NAMES = [
        'duration_seconds',
        'time_of_day',
        'day_of_week',
        'is_weekend',
        'is_business_hours',
        'total_bytes',
        'total_packets',
        'bytes_per_second',
        'packets_per_second',
        'upload_download_ratio',
        'packets_upload_ratio',
        'unique_dest_ips',
        'unique_dest_ports',
        'unique_protocols',
        'unique_services',
        'tcp_count',
        'udp_count',
        'icmp_count',
        'other_proto_count',
        'tcp_ratio',
        'udp_ratio',
        'http_count',
        'https_count',
        'dns_count',
        'ssh_count',
        'successful_connections',
        'failed_connections',
        'rejected_connections',
        'success_ratio',
        'avg_packet_size',
        'std_packet_size',
        'avg_connection_duration',
        'connection_rate',
        'port_diversity_score',
    ]
    
    FLOW_FEATURE_NAMES = [
        'duration',
        'bytes_total',
        'packets_total',
        'bytes_per_packet',
        'upload_ratio',
        'is_tcp',
        'is_udp',
        'is_established',
        'is_rejected',
    ]
    
    # Connection states indicating failure
    FAILED_STATES = {'S0', 'REJ', 'RSTOS0', 'RSTRH'}
    REJECTED_STATES = {'REJ'}
    SUCCESSFUL_STATES = {'SF', 'S1', 'S2', 'S3'}
    
    # Well-known ports
    WELL_KNOWN_PORTS = set(range(0, 1024))
    
    def __init__(self):
        self.stats = {
            'sessions_processed': 0,
            'flows_processed': 0,
            'errors': 0,
        }
    
    def extract_session_features(
        self,
        session: Session,
        connections: QuerySet[ConnectionRecord] = None
    ) -> SessionFeatures:
        """
        Extract all features for a session
        
        Args:
            session: Session object
            connections: QuerySet of ConnectionRecords (optional, will fetch if not provided)
            
        Returns:
            SessionFeatures object (not saved)
        """
        logger.debug(f"Extracting features for session {session.session_id}")
        
        try:
            if connections is None:
                connections = session.connections.all()
            
            conn_list = list(connections)
            
            if not conn_list:
                logger.warning(f"No connections for session {session.session_id}")
                return self._empty_session_features(session)
            
            # Calculate all feature categories
            temporal = self._calculate_temporal_features(session, conn_list)
            volume = self._calculate_volume_features(conn_list, temporal['duration_seconds'])
            direction = self._calculate_directionality_features(conn_list)
            patterns = self._calculate_pattern_features(conn_list)
            protocols = self._calculate_protocol_distribution(conn_list)
            services = self._calculate_service_distribution(conn_list)
            states = self._calculate_state_features(conn_list)
            behavioral = self._calculate_behavioral_features(conn_list, temporal['duration_seconds'])
            
            # Build feature vector
            feature_vector = self._build_session_feature_vector(
                temporal, volume, direction, patterns, protocols, services, states, behavioral
            )
            
            # Create SessionFeatures object
            features = SessionFeatures(
                session=session,
                
                # Temporal
                duration_seconds=temporal['duration_seconds'],
                time_of_day=temporal['time_of_day'],
                day_of_week=temporal['day_of_week'],
                is_weekend=temporal['is_weekend'],
                is_business_hours=temporal['is_business_hours'],
                
                # Volume
                total_bytes=volume['total_bytes'],
                total_packets=volume['total_packets'],
                bytes_per_second=volume['bytes_per_second'],
                packets_per_second=volume['packets_per_second'],
                
                # Directionality
                upload_download_ratio=direction['upload_download_ratio'],
                packets_upload_ratio=direction['packets_upload_ratio'],
                
                # Patterns
                unique_dest_ips=patterns['unique_dest_ips'],
                unique_dest_ports=patterns['unique_dest_ports'],
                unique_protocols=patterns['unique_protocols'],
                unique_services=patterns['unique_services'],
                
                # Protocols
                tcp_count=protocols['tcp'],
                udp_count=protocols['udp'],
                icmp_count=protocols['icmp'],
                other_proto_count=protocols['other'],
                tcp_ratio=protocols['tcp_ratio'],
                udp_ratio=protocols['udp_ratio'],
                
                # Services
                http_count=services['http'],
                https_count=services['https'],
                dns_count=services['dns'],
                ssh_count=services['ssh'],
                other_service_count=services['other'],
                
                # States
                successful_connections=states['successful'],
                failed_connections=states['failed'],
                rejected_connections=states['rejected'],
                success_ratio=states['success_ratio'],
                
                # Behavioral
                avg_packet_size=behavioral['avg_packet_size'],
                std_packet_size=behavioral['std_packet_size'],
                avg_connection_duration=behavioral['avg_connection_duration'],
                std_connection_duration=behavioral['std_connection_duration'],
                connection_rate=behavioral['connection_rate'],
                
                # Port features
                uses_well_known_ports=patterns['uses_well_known_ports'],
                uses_high_ports=patterns['uses_high_ports'],
                port_diversity_score=patterns['port_diversity_score'],
                
                # ML features
                feature_vector=feature_vector,
                feature_names=self.SESSION_FEATURE_NAMES,
                extractor_version=self.VERSION,
            )
            
            self.stats['sessions_processed'] += 1
            return features
            
        except Exception as e:
            logger.error(f"Error extracting session features: {e}")
            self.stats['errors'] += 1
            raise
    
    def extract_flow_features(self, connection: ConnectionRecord, session: Session) -> FlowFeatures:
        """session is now required (non‑None)"""
        try:
            duration = connection.duration or 0.0
            orig_bytes = connection.orig_bytes or 0
            resp_bytes = connection.resp_bytes or 0
            orig_pkts = connection.orig_pkts or 0
            resp_pkts = connection.resp_pkts or 0

            total_bytes = orig_bytes + resp_bytes
            total_packets = orig_pkts + resp_pkts

            bytes_per_packet = total_bytes / total_packets if total_packets > 0 else 0
            upload_ratio = orig_bytes / total_bytes if total_bytes > 0 else 0.5

            # Direction
            if orig_bytes > resp_bytes * 2:
                direction = 'outbound'
            elif resp_bytes > orig_bytes * 2:
                direction = 'inbound'
            else:
                direction = 'bidirectional'

            # State flags
            conn_state = connection.conn_state or ''
            is_established = conn_state in self.SUCCESSFUL_STATES
            is_rejected = conn_state in self.REJECTED_STATES

            # Inter-arrival time mean (approximated)
            inter_arrival_mean = duration / total_packets if total_packets > 0 else None

            feature_vector = [
                duration, total_bytes, total_packets, bytes_per_packet, upload_ratio,
                1.0 if connection.proto == 'tcp' else 0.0,
                1.0 if connection.proto == 'udp' else 0.0,
                1.0 if is_established else 0.0,
                1.0 if is_rejected else 0.0,
            ]

            flow = FlowFeatures(
                connection=connection,
                session=session,
                flow_id=f"flow_{connection.uid}",
                protocol=connection.proto,
                service=connection.service or '',
                src_port=connection.orig_p,      # new
                dst_port=connection.resp_p,      # new
                bytes_total=total_bytes,
                packets_total=total_packets,
                bytes_per_packet=bytes_per_packet,
                direction=direction,
                upload_ratio=upload_ratio,
                duration=duration,
                inter_arrival_time_mean=inter_arrival_mean,
                state=conn_state,
                is_established=is_established,
                is_rejected=is_rejected,
                feature_vector=feature_vector,
            )
            self.stats['flows_processed'] += 1
            return flow
        except Exception as e:
            logger.error(f"Error extracting flow features: {e}")
            self.stats['errors'] += 1
            raise
    
    def _calculate_temporal_features(
        self,
        session: Session,
        connections: List[ConnectionRecord]
    ) -> Dict[str, Any]:
        """Calculate temporal features"""
        start_time = session.start_time
        end_time = session.end_time or timezone.now()
        
        duration = (end_time - start_time).total_seconds()
        hour = start_time.hour
        day = start_time.weekday()
        
        return {
            'duration_seconds': max(duration, 0.001),
            'time_of_day': hour,
            'day_of_week': day,
            'is_weekend': day >= 5,
            'is_business_hours': 9 <= hour <= 17 and day < 5,
        }
    
    def _calculate_volume_features(
        self,
        connections: List[ConnectionRecord],
        duration: float
    ) -> Dict[str, Any]:
        """Calculate volume-related features"""
        total_bytes = sum((c.orig_bytes or 0) + (c.resp_bytes or 0) for c in connections)
        total_packets = sum((c.orig_pkts or 0) + (c.resp_pkts or 0) for c in connections)
        
        return {
            'total_bytes': total_bytes,
            'total_packets': total_packets,
            'bytes_per_second': total_bytes / duration if duration > 0 else 0,
            'packets_per_second': total_packets / duration if duration > 0 else 0,
        }
    
    def _calculate_directionality_features(
        self,
        connections: List[ConnectionRecord]
    ) -> Dict[str, float]:
        """Calculate directionality features"""
        total_upload = sum(c.orig_bytes or 0 for c in connections)
        total_download = sum(c.resp_bytes or 0 for c in connections)
        total_bytes = total_upload + total_download
        
        upload_packets = sum(c.orig_pkts or 0 for c in connections)
        total_packets = sum((c.orig_pkts or 0) + (c.resp_pkts or 0) for c in connections)
        
        return {
            'upload_download_ratio': total_upload / total_bytes if total_bytes > 0 else 0.5,
            'packets_upload_ratio': upload_packets / total_packets if total_packets > 0 else 0.5,
        }
    
    def _calculate_pattern_features(
        self,
        connections: List[ConnectionRecord]
    ) -> Dict[str, Any]:
        """Calculate connection pattern features"""
        dest_ips = set(c.resp_h_hash for c in connections)
        dest_ports = set(c.resp_p for c in connections)
        protocols = set(c.proto for c in connections)
        services = set(c.service for c in connections if c.service)
        
        # Port analysis
        well_known_ports = dest_ports & self.WELL_KNOWN_PORTS
        high_ports = dest_ports - self.WELL_KNOWN_PORTS
        
        # Port diversity score (normalized)
        port_diversity = len(dest_ports) / max(len(connections), 1)
        
        return {
            'unique_dest_ips': len(dest_ips),
            'unique_dest_ports': len(dest_ports),
            'unique_protocols': len(protocols),
            'unique_services': len(services),
            'uses_well_known_ports': len(well_known_ports) > 0,
            'uses_high_ports': len(high_ports) > 0,
            'port_diversity_score': min(port_diversity, 1.0),
        }
    
    def _calculate_protocol_distribution(
        self,
        connections: List[ConnectionRecord]
    ) -> Dict[str, Any]:
        """Calculate protocol distribution"""
        counts = defaultdict(int)
        for conn in connections:
            proto = (conn.proto or '').lower()
            if proto == 'tcp':
                counts['tcp'] += 1
            elif proto == 'udp':
                counts['udp'] += 1
            elif proto == 'icmp':
                counts['icmp'] += 1
            else:
                counts['other'] += 1
        
        total = len(connections) or 1
        
        return {
            'tcp': counts['tcp'],
            'udp': counts['udp'],
            'icmp': counts['icmp'],
            'other': counts['other'],
            'tcp_ratio': counts['tcp'] / total,
            'udp_ratio': counts['udp'] / total,
        }
    
    def _calculate_service_distribution(
        self,
        connections: List[ConnectionRecord]
    ) -> Dict[str, int]:
        """Calculate service distribution"""
        counts = defaultdict(int)
        for conn in connections:
            service = (conn.service or '').lower()
            if service in ['http']:
                counts['http'] += 1
            elif service in ['https', 'ssl', 'tls']:
                counts['https'] += 1
            elif service == 'dns':
                counts['dns'] += 1
            elif service == 'ssh':
                counts['ssh'] += 1
            else:
                counts['other'] += 1
        
        return {
            'http': counts['http'],
            'https': counts['https'],
            'dns': counts['dns'],
            'ssh': counts['ssh'],
            'other': counts['other'],
        }
    
    def _calculate_state_features(
        self,
        connections: List[ConnectionRecord]
    ) -> Dict[str, Any]:
        """Calculate connection state features"""
        successful = sum(1 for c in connections if c.conn_state in self.SUCCESSFUL_STATES)
        failed = sum(1 for c in connections if c.conn_state in self.FAILED_STATES)
        rejected = sum(1 for c in connections if c.conn_state in self.REJECTED_STATES)
        total = len(connections) or 1
        
        return {
            'successful': successful,
            'failed': failed,
            'rejected': rejected,
            'success_ratio': successful / total,
        }
    
    def _calculate_behavioral_features(
        self,
        connections: List[ConnectionRecord],
        duration: float
    ) -> Dict[str, float]:
        """Calculate behavioral features"""
        # Packet sizes
        packet_sizes = []
        for conn in connections:
            total_bytes = (conn.orig_bytes or 0) + (conn.resp_bytes or 0)
            total_packets = (conn.orig_pkts or 0) + (conn.resp_pkts or 0)
            if total_packets > 0:
                packet_sizes.append(total_bytes / total_packets)
        
        # Connection durations
        durations = [c.duration for c in connections if c.duration is not None and c.duration > 0]
        
        return {
            'avg_packet_size': float(np.mean(packet_sizes)) if packet_sizes else 0.0,
            'std_packet_size': float(np.std(packet_sizes)) if packet_sizes else 0.0,
            'avg_connection_duration': float(np.mean(durations)) if durations else 0.0,
            'std_connection_duration': float(np.std(durations)) if durations else 0.0,
            'connection_rate': len(connections) / duration if duration > 0 else 0,
        }
    
    def _build_session_feature_vector(
        self,
        temporal: Dict,
        volume: Dict,
        direction: Dict,
        patterns: Dict,
        protocols: Dict,
        services: Dict,
        states: Dict,
        behavioral: Dict
    ) -> List[float]:
        """Build feature vector in consistent order"""
        return [
            float(temporal['duration_seconds']),
            float(temporal['time_of_day']),
            float(temporal['day_of_week']),
            float(temporal['is_weekend']),
            float(temporal['is_business_hours']),
            float(volume['total_bytes']),
            float(volume['total_packets']),
            float(volume['bytes_per_second']),
            float(volume['packets_per_second']),
            float(direction['upload_download_ratio']),
            float(direction['packets_upload_ratio']),
            float(patterns['unique_dest_ips']),
            float(patterns['unique_dest_ports']),
            float(patterns['unique_protocols']),
            float(patterns['unique_services']),
            float(protocols['tcp']),
            float(protocols['udp']),
            float(protocols['icmp']),
            float(protocols['other']),
            float(protocols['tcp_ratio']),
            float(protocols['udp_ratio']),
            float(services['http']),
            float(services['https']),
            float(services['dns']),
            float(services['ssh']),
            float(states['successful']),
            float(states['failed']),
            float(states['rejected']),
            float(states['success_ratio']),
            float(behavioral['avg_packet_size']),
            float(behavioral['std_packet_size']),
            float(behavioral['avg_connection_duration']),
            float(behavioral['connection_rate']),
            float(patterns['port_diversity_score']),
        ]
    
    def _empty_session_features(self, session: Session) -> SessionFeatures:
        """Create empty features for sessions with no connections"""
        return SessionFeatures(
            session=session,
            feature_vector=[0.0] * len(self.SESSION_FEATURE_NAMES),
            feature_names=self.SESSION_FEATURE_NAMES,
            extractor_version=self.VERSION,
        )
    
    def get_stats(self) -> Dict[str, int]:
        """Get processing statistics"""
        return self.stats.copy()
    
    def reset_stats(self):
        """Reset statistics"""
        self.stats = {k: 0 for k in self.stats}