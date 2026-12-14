"""
Log file parsers for different data sources
Supports: Zeek conn, dns, http, ssl, notice, weird, dhcp; and RADIUS
"""
import json
import hashlib
import logging
from datetime import datetime
from decimal import Decimal
from typing import Dict, List, Optional, Generator, Any
from django.conf import settings
from django.utils import timezone

logger = logging.getLogger(__name__)


class ParserError(Exception):
    """Custom exception for parsing errors"""
    pass


class BaseParser:
    """Base class for log parsers"""
    
    def __init__(self, anonymization_salt: str = None):
        self.salt = anonymization_salt or getattr(settings, 'ANONYMIZATION_SALT', '')
        self.stats = {
            'total_lines': 0,
            'parsed_records': 0,
            'skipped_lines': 0,
            'errors': 0,
        }
    
    def hash_identifier(self, value: str) -> str:
        """Hash an identifier for privacy protection"""
        if not value or value == '-':
            return ''
        combined = f"{value}{self.salt}"
        return hashlib.sha256(combined.encode()).hexdigest()[:32]
    
    def truncate(self, value: Any, max_length: int) -> str:
        """Safely truncate a value to max_length"""
        if value is None:
            return ''
        str_value = str(value)
        if len(str_value) > max_length:
            logger.debug(f"Truncating value from {len(str_value)} to {max_length}: {str_value[:50]}...")
            return str_value[:max_length]
        return str_value
    
    def get_stats(self) -> Dict[str, int]:
        """Get parsing statistics"""
        return self.stats.copy()
    
    def reset_stats(self):
        """Reset parsing statistics"""
        self.stats = {k: 0 for k in self.stats}
    
    def _safe_float(self, value: Any) -> Optional[float]:
        if value is None or value == '-':
            return None
        try:
            return float(value)
        except (ValueError, TypeError):
            return None
    
    def _safe_int(self, value: Any) -> int:
        if value is None or value == '-':
            return 0
        try:
            return int(float(value))
        except (ValueError, TypeError):
            return 0


# =============================================================================
# Zeek parsers
# =============================================================================

class ZeekConnLogParser(BaseParser):
    """
    Parser for Zeek conn.log (JSON format)
    """
    FIELD_LENGTHS = {
        'uid': 100,
        'proto': 20,
        'service': 100,
        'conn_state': 50,
        'history': 500,
    }
    
    CONN_STATE_MAPPING = {
        'S0': 'Connection attempt, no reply',
        'S1': 'Connection established, not terminated',
        'SF': 'Normal establishment and termination',
        'REJ': 'Connection rejected',
        'S2': 'Established, originator attempts close',
        'S3': 'Established, responder attempts close',
        'RSTO': 'Established, originator aborted',
        'RSTR': 'Established, responder aborted',
        'RSTOS0': 'Originator sent SYN then RST',
        'RSTRH': 'Responder sent SYN ACK then RST',
        'SH': 'Originator sent SYN then FIN',
        'SHR': 'Responder sent SYN ACK then FIN',
        'OTH': 'No SYN, just midstream traffic',
    }
    
    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        self.stats['total_lines'] += 1
        if not line or line.startswith('#'):
            self.stats['skipped_lines'] += 1
            return None
        
        try:
            data = json.loads(line.strip())
        except json.JSONDecodeError as e:
            logger.warning(f"JSON decode error in conn.log: {e}")
            self.stats['errors'] += 1
            return None
        
        if 'ts' not in data or 'uid' not in data:
            self.stats['errors'] += 1
            return None
        
        try:
            record = self._transform_record(data)
            self.stats['parsed_records'] += 1
            return record
        except Exception as e:
            logger.warning(f"Error transforming conn record: {e}")
            self.stats['errors'] += 1
            return None
    
    def _transform_record(self, data: Dict) -> Dict:
        # Handle both nested 'id' and flat fields
        if 'id' in data and isinstance(data['id'], dict):
            orig_h = data['id'].get('orig_h', '')
            resp_h = data['id'].get('resp_h', '')
            orig_p = data['id'].get('orig_p', 0)
            resp_p = data['id'].get('resp_p', 0)
        else:
            orig_h = data.get('id.orig_h', '')
            resp_h = data.get('id.resp_h', '')
            orig_p = data.get('id.orig_p', 0)
            resp_p = data.get('id.resp_p', 0)
        
        orig_mac = data.get('orig_l2_addr', '')
        resp_mac = data.get('resp_l2_addr', '')
        if orig_mac == '-':
            orig_mac = ''
        if resp_mac == '-':
            resp_mac = ''
        
        return {
            'ts': Decimal(str(data['ts'])),
            'uid': self.truncate(data['uid'], self.FIELD_LENGTHS['uid']),
            'orig_h_hash': self.hash_identifier(orig_h),
            'resp_h_hash': self.hash_identifier(resp_h),
            'orig_l2_addr_hash': self.hash_identifier(orig_mac),
            'resp_l2_addr_hash': self.hash_identifier(resp_mac),
            'orig_p': int(orig_p) if orig_p else 0,
            'resp_p': int(resp_p) if resp_p else 0,
            'proto': self.truncate(data.get('proto', ''), self.FIELD_LENGTHS['proto']),
            'service': self.truncate(data.get('service') or '', self.FIELD_LENGTHS['service']),
            'duration': self._safe_float(data.get('duration')),
            'orig_bytes': self._safe_int(data.get('orig_bytes', 0)),
            'resp_bytes': self._safe_int(data.get('resp_bytes', 0)),
            'conn_state': self.truncate(data.get('conn_state', ''), self.FIELD_LENGTHS['conn_state']),
            'local_orig': data.get('local_orig'),
            'local_resp': data.get('local_resp'),
            'missed_bytes': self._safe_int(data.get('missed_bytes', 0)),
            'history': self.truncate(data.get('history') or '', self.FIELD_LENGTHS['history']),
            'orig_pkts': self._safe_int(data.get('orig_pkts', 0)),
            'orig_ip_bytes': self._safe_int(data.get('orig_ip_bytes', 0)),
            'resp_pkts': self._safe_int(data.get('resp_pkts', 0)),
            'resp_ip_bytes': self._safe_int(data.get('resp_ip_bytes', 0)),
            'tunnel_parents': data.get('tunnel_parents'),
            'raw_data': {
                'original_fields': list(data.keys()),
                'conn_state_meaning': self.CONN_STATE_MAPPING.get(data.get('conn_state', ''), 'Unknown'),
                'has_mac_addresses': bool(orig_mac or resp_mac),
            }
        }
    
    def parse_file(self, file_path: str) -> Generator[Dict, None, None]:
        self.reset_stats()
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                rec = self.parse_line(line)
                if rec:
                    yield rec


class ZeekDNSLogParser(BaseParser):
    """Parser for Zeek dns.log"""
    FIELD_LENGTHS = {
        'uid': 100,
        'proto': 20,
        'qtype_name': 50,
        'rcode_name': 50,
    }
    
    def parse_line(self, line: str) -> Optional[Dict]:
        self.stats['total_lines'] += 1
        if not line or line.startswith('#'):
            self.stats['skipped_lines'] += 1
            return None
        try:
            data = json.loads(line.strip())
        except json.JSONDecodeError:
            self.stats['errors'] += 1
            return None
        
        if 'ts' not in data or 'uid' not in data:
            self.stats['errors'] += 1
            return None
        
        # Extract src/dst IPs (may be in 'id' dict)
        if 'id' in data and isinstance(data['id'], dict):
            orig_h = data['id'].get('orig_h', '')
            resp_h = data['id'].get('resp_h', '')
        else:
            orig_h = data.get('id.orig_h', '')
            resp_h = data.get('id.resp_h', '')
        
        record = {
            'ts': Decimal(str(data['ts'])),
            'uid': self.truncate(data['uid'], self.FIELD_LENGTHS['uid']),
            'orig_h_hash': self.hash_identifier(orig_h),
            'resp_h_hash': self.hash_identifier(resp_h),
            'proto': self.truncate(data.get('proto', ''), self.FIELD_LENGTHS['proto']),
            'query_hash': self.hash_identifier(data.get('query', '')),
            'qclass': data.get('qclass'),
            'qtype': data.get('qtype'),
            'qtype_name': self.truncate(data.get('qtype_name', ''), self.FIELD_LENGTHS['qtype_name']),
            'rcode': data.get('rcode'),
            'rcode_name': self.truncate(data.get('rcode_name', ''), self.FIELD_LENGTHS['rcode_name']),
            'answers': [self.hash_identifier(a) for a in data.get('answers', [])],
            'TTLs': data.get('TTLs', []),
            'rejected': data.get('rejected', False),
        }
        self.stats['parsed_records'] += 1
        return record
    
    def parse_file(self, file_path: str) -> Generator[Dict, None, None]:
        self.reset_stats()
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                rec = self.parse_line(line)
                if rec:
                    yield rec


class ZeekHTTPLogParser(BaseParser):
    """Parser for Zeek http.log"""
    FIELD_LENGTHS = {
        'uid': 100,
        'method': 20,
        'host': 255,
        'uri': 2000,
        'user_agent': 500,
        'status_code': 10,
    }
    
    def parse_line(self, line: str) -> Optional[Dict]:
        self.stats['total_lines'] += 1
        if not line or line.startswith('#'):
            self.stats['skipped_lines'] += 1
            return None
        try:
            data = json.loads(line.strip())
        except json.JSONDecodeError:
            self.stats['errors'] += 1
            return None
        
        if 'ts' not in data or 'uid' not in data:
            self.stats['errors'] += 1
            return None
        
        if 'id' in data and isinstance(data['id'], dict):
            orig_h = data['id'].get('orig_h', '')
            resp_h = data['id'].get('resp_h', '')
        else:
            orig_h = data.get('id.orig_h', '')
            resp_h = data.get('id.resp_h', '')
        
        record = {
            'ts': Decimal(str(data['ts'])),
            'uid': self.truncate(data['uid'], self.FIELD_LENGTHS['uid']),
            'orig_h_hash': self.hash_identifier(orig_h),
            'resp_h_hash': self.hash_identifier(resp_h),
            'method': self.truncate(data.get('method', ''), self.FIELD_LENGTHS['method']),
            'host_hash': self.hash_identifier(data.get('host', '')),  # hostname hashed
            'uri': self.truncate(data.get('uri', ''), self.FIELD_LENGTHS['uri']),
            'user_agent': self.truncate(data.get('user_agent', ''), self.FIELD_LENGTHS['user_agent']),
            'status_code': self.truncate(str(data.get('status_code', '')), self.FIELD_LENGTHS['status_code']),
            'referrer': self.truncate(data.get('referrer', ''), 255),
            'version': self.truncate(data.get('version', ''), 20),
            'request_body_len': self._safe_int(data.get('request_body_len', 0)),
            'response_body_len': self._safe_int(data.get('response_body_len', 0)),
        }
        self.stats['parsed_records'] += 1
        return record
    
    def parse_file(self, file_path: str) -> Generator[Dict, None, None]:
        self.reset_stats()
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                rec = self.parse_line(line)
                if rec:
                    yield rec


class ZeekSSLLogParser(BaseParser):
    """Parser for Zeek ssl.log"""
    FIELD_LENGTHS = {
        'uid': 100,
        'server_name': 255,
        'issuer': 500,
        'subject': 500,
        'version': 20,
        'cipher': 100,
    }
    
    def parse_line(self, line: str) -> Optional[Dict]:
        self.stats['total_lines'] += 1
        if not line or line.startswith('#'):
            self.stats['skipped_lines'] += 1
            return None
        try:
            data = json.loads(line.strip())
        except json.JSONDecodeError:
            self.stats['errors'] += 1
            return None
        
        if 'ts' not in data or 'uid' not in data:
            self.stats['errors'] += 1
            return None
        
        if 'id' in data and isinstance(data['id'], dict):
            orig_h = data['id'].get('orig_h', '')
            resp_h = data['id'].get('resp_h', '')
        else:
            orig_h = data.get('id.orig_h', '')
            resp_h = data.get('id.resp_h', '')
        
        record = {
            'ts': Decimal(str(data['ts'])),
            'uid': self.truncate(data['uid'], self.FIELD_LENGTHS['uid']),
            'orig_h_hash': self.hash_identifier(orig_h),
            'resp_h_hash': self.hash_identifier(resp_h),
            'server_name': self.hash_identifier(data.get('server_name', '')),  # SNI hashed
            'issuer': self.truncate(data.get('issuer', ''), self.FIELD_LENGTHS['issuer']),
            'subject': self.truncate(data.get('subject', ''), self.FIELD_LENGTHS['subject']),
            'version': self.truncate(data.get('version', ''), self.FIELD_LENGTHS['version']),
            'cipher': self.truncate(data.get('cipher', ''), self.FIELD_LENGTHS['cipher']),
            'certificate_chain': data.get('certificate_chain', []),
            'validation_status': data.get('validation_status', ''),
        }
        self.stats['parsed_records'] += 1
        return record
    
    def parse_file(self, file_path: str) -> Generator[Dict, None, None]:
        self.reset_stats()
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                rec = self.parse_line(line)
                if rec:
                    yield rec


class ZeekNoticeLogParser(BaseParser):
    """Parser for Zeek notice.log (alerts)"""
    FIELD_LENGTHS = {
        'uid': 100,
        'note': 200,
        'msg': 500,
        'sub': 200,
        'src': 64,
        'dst': 64,
    }
    
    def parse_line(self, line: str) -> Optional[Dict]:
        self.stats['total_lines'] += 1
        if not line or line.startswith('#'):
            self.stats['skipped_lines'] += 1
            return None
        try:
            data = json.loads(line.strip())
        except json.JSONDecodeError:
            self.stats['errors'] += 1
            return None
        
        record = {
            'ts': Decimal(str(data.get('ts', 0))),
            'uid': self.truncate(data.get('uid', ''), self.FIELD_LENGTHS['uid']),
            'note': self.truncate(data.get('note', ''), self.FIELD_LENGTHS['note']),
            'msg': self.truncate(data.get('msg', ''), self.FIELD_LENGTHS['msg']),
            'sub': self.truncate(data.get('sub', ''), self.FIELD_LENGTHS['sub']),
            'src_hash': self.hash_identifier(data.get('src', '')),
            'dst_hash': self.hash_identifier(data.get('dst', '')),
            'p': self._safe_int(data.get('p', 0)),
            'peer_descr': data.get('peer_descr', ''),
            'actions': data.get('actions', []),
            'suppress_for': self._safe_int(data.get('suppress_for', 0)),
            'dropped': data.get('dropped', False),
        }
        self.stats['parsed_records'] += 1
        return record
    
    def parse_file(self, file_path: str) -> Generator[Dict, None, None]:
        self.reset_stats()
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                rec = self.parse_line(line)
                if rec:
                    yield rec


class ZeekWeirdLogParser(BaseParser):
    """Parser for Zeek weird.log (unusual events)"""
    FIELD_LENGTHS = {
        'name': 200,
        'addl': 500,
        'peer': 100,
    }
    
    def parse_line(self, line: str) -> Optional[Dict]:
        self.stats['total_lines'] += 1
        if not line or line.startswith('#'):
            self.stats['skipped_lines'] += 1
            return None
        try:
            data = json.loads(line.strip())
        except json.JSONDecodeError:
            self.stats['errors'] += 1
            return None
        
        if 'id' in data and isinstance(data['id'], dict):
            orig_h = data['id'].get('orig_h', '')
            resp_h = data['id'].get('resp_h', '')
        else:
            orig_h = data.get('id.orig_h', '')
            resp_h = data.get('id.resp_h', '')
        
        record = {
            'ts': Decimal(str(data.get('ts', 0))),
            'uid': data.get('uid', ''),
            'orig_h_hash': self.hash_identifier(orig_h),
            'resp_h_hash': self.hash_identifier(resp_h),
            'name': self.truncate(data.get('name', ''), self.FIELD_LENGTHS['name']),
            'addl': self.truncate(data.get('addl', ''), self.FIELD_LENGTHS['addl']),
            'peer': self.truncate(data.get('peer', ''), self.FIELD_LENGTHS['peer']),
        }
        self.stats['parsed_records'] += 1
        return record
    
    def parse_file(self, file_path: str) -> Generator[Dict, None, None]:
        self.reset_stats()
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                rec = self.parse_line(line)
                if rec:
                    yield rec


class ZeekDHCPLogParser(BaseParser):
    """Parser for Zeek dhcp.log"""
    FIELD_LENGTHS = {
        'uid': 100,
        'mac': 64,
        'assigned_ip': 64,
    }
    
    def parse_line(self, line: str) -> Optional[Dict]:
        self.stats['total_lines'] += 1
        if not line or line.startswith('#'):
            self.stats['skipped_lines'] += 1
            return None
        try:
            data = json.loads(line.strip())
        except json.JSONDecodeError:
            self.stats['errors'] += 1
            return None
        
        if 'id' in data and isinstance(data['id'], dict):
            orig_h = data['id'].get('orig_h', '')
            resp_h = data['id'].get('resp_h', '')
        else:
            orig_h = data.get('id.orig_h', '')
            resp_h = data.get('id.resp_h', '')
        
        record = {
            'ts': Decimal(str(data.get('ts', 0))),
            'uid': self.truncate(data.get('uid', ''), self.FIELD_LENGTHS['uid']),
            'orig_h_hash': self.hash_identifier(orig_h),
            'resp_h_hash': self.hash_identifier(resp_h),
            'mac_hash': self.hash_identifier(data.get('mac', '')),
            'assigned_ip_hash': self.hash_identifier(data.get('assigned_ip', '')),
            'lease_time': self._safe_int(data.get('lease_time', 0)),
            'msg_type': data.get('msg_type', ''),
            'requested_addr': data.get('requested_addr', ''),
        }
        self.stats['parsed_records'] += 1
        return record
    
    def parse_file(self, file_path: str) -> Generator[Dict, None, None]:
        self.reset_stats()
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                rec = self.parse_line(line)
                if rec:
                    yield rec


# =============================================================================
# RADIUS parser
# =============================================================================

class RADIUSLogParser(BaseParser):
    """Parser for RADIUS authentication/accounting logs (JSON format)"""
    
    def parse_line(self, line: str) -> Optional[Dict]:
        self.stats['total_lines'] += 1
        if not line or line.startswith('#'):
            self.stats['skipped_lines'] += 1
            return None
        
        try:
            data = json.loads(line.strip())
        except json.JSONDecodeError as e:
            logger.warning(f"JSON decode error in RADIUS log: {e}")
            self.stats['errors'] += 1
            return None
        
        try:
            record = self._transform_record(data)
            self.stats['parsed_records'] += 1
            return record
        except Exception as e:
            logger.warning(f"Error transforming RADIUS record: {e}")
            self.stats['errors'] += 1
            return None
    
    def _transform_record(self, data: Dict) -> Dict:
        event_type = self._determine_event_type(data)
        return {
            'timestamp': self._parse_timestamp(data.get('timestamp')),
            'event_type': event_type,
            'user_hash': self.hash_identifier(data.get('User-Name', '')),
            'mac_hash': self.hash_identifier(data.get('Calling-Station-Id', '')),
            'nas_ip': data.get('NAS-IP-Address'),
            'nas_port': self._safe_int(data.get('NAS-Port')),
            'nas_port_type': self.truncate(data.get('NAS-Port-Type', ''), 50),
            'called_station_id': self.truncate(data.get('Called-Station-Id', ''), 100),
            'acct_session_id': self.truncate(data.get('Acct-Session-Id', ''), 100),
            'session_time': self._safe_int(data.get('Acct-Session-Time', 0)),
            'input_octets': self._safe_int(data.get('Acct-Input-Octets', 0)),
            'output_octets': self._safe_int(data.get('Acct-Output-Octets', 0)),
            'input_packets': self._safe_int(data.get('Acct-Input-Packets', 0)),
            'output_packets': self._safe_int(data.get('Acct-Output-Packets', 0)),
            'terminate_cause': self.truncate(data.get('Acct-Terminate-Cause', ''), 100),
            'reply_message': self.truncate(data.get('Reply-Message', ''), 255),
        }
    
    def _determine_event_type(self, data: Dict) -> str:
        packet_type = data.get('Packet-Type', '').lower()
        acct_status = data.get('Acct-Status-Type', '').lower()
        if 'access-accept' in packet_type:
            return 'AUTH_ACCEPT'
        elif 'access-reject' in packet_type:
            return 'AUTH_REJECT'
        elif acct_status == 'start':
            return 'ACCT_START'
        elif acct_status == 'stop':
            return 'ACCT_STOP'
        elif acct_status in ['interim-update', 'alive']:
            return 'ACCT_UPDATE'
        return 'AUTH_ACCEPT'
    
    def _parse_timestamp(self, ts) -> datetime:
        if isinstance(ts, datetime):
            return ts
        if isinstance(ts, (int, float)):
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        if isinstance(ts, str):
            try:
                return datetime.fromisoformat(ts.replace('Z', '+00:00'))
            except ValueError:
                pass
            try:
                return datetime.fromtimestamp(float(ts), tz=timezone.utc)
            except ValueError:
                pass
        return timezone.now()
    
    def parse_file(self, file_path: str) -> Generator[Dict, None, None]:
        self.reset_stats()
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                rec = self.parse_line(line)
                if rec:
                    yield rec


# =============================================================================
# Factory function
# =============================================================================

def get_parser(source_type: str, file_name: str = None) -> BaseParser:
    """
    Factory to return appropriate parser based on source type and file name.
    
    Args:
        source_type: One of 'ZEEK', 'RADIUS', 'TCPDUMP', etc.
        file_name: Name of the log file (e.g., 'conn.log', 'dns.log')
    
    Returns:
        An instance of the appropriate parser.
    """
    if source_type == 'RADIUS':
        return RADIUSLogParser()
    
    if source_type == 'ZEEK' and file_name:
        name = file_name.lower()
        if name.startswith('conn.'):
            return ZeekConnLogParser()
        elif name.startswith('dns.'):
            return ZeekDNSLogParser()
        elif name.startswith('http.'):
            return ZeekHTTPLogParser()
        elif name.startswith('ssl.'):
            return ZeekSSLLogParser()
        elif name.startswith('notice.'):
            return ZeekNoticeLogParser()
        elif name.startswith('weird.'):
            return ZeekWeirdLogParser()
        elif name.startswith('dhcp.'):
            return ZeekDHCPLogParser()
        else:
            # Default fallback for other Zeek logs (e.g., files.log, smb.log)
            logger.warning(f"No specific parser for {file_name}, using generic Zeek JSON parser.")
            # You could implement a generic JSON parser that stores raw fields.
            return ZeekConnLogParser()  # Safe fallback
    
    # Default: Zeek conn.log parser
    return ZeekConnLogParser()