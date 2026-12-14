"""
Import processed PCAP data (Zeek conn.log) from CIC-IDS-2017 or similar datasets
into the Django database for ML training.

Handles large files (GB-sized) efficiently using:
- Streaming/chunked reading
- Batch database inserts
- Memory-efficient processing

FIXES IN THIS VERSION (see inline comments marked FIX:):
1. CRITICAL: Session(ap_id=source_name) wrote a plain string into the
   UUID column backing the `ap` ForeignKey, crashing bulk_create() with
   an "invalid input syntax for type uuid" error on every run. Changed
   to ap_identifier=source_name (the actual CharField meant for this).
2. SessionAggregator no longer wipes all in-progress session state at
   every chunk boundary. Previously, aggregator.clear() after each
   chunk silently split any session whose connections straddled a
   chunk_size boundary into multiple fake sessions, regardless of
   session_timeout. Now only sessions that are provably closed (last
   connection older than session_timeout relative to the newest
   timestamp seen so far) are finalized each chunk; each device's
   possibly-still-open tail carries into the next chunk. flush_all()
   finalizes whatever's left once the file is fully read.
3. Timestamps used datetime.fromtimestamp() (server LOCAL time) and then
   treated the result as if it were already UTC via pytz.utc.localize().
   Switched to datetime.utcfromtimestamp() so the wall-clock value is
   actually UTC before localizing.
4. FEATURE_NAMES was missing 4 fields that both SessionFeatures and
   ExternalFeatureExtractor.extract() actually have (other_service_count,
   std_connection_duration, uses_well_known_ports, uses_high_ports),
   despite this file's own comment saying the list "must match
   SessionFeatures model". Those values were being computed and then
   silently discarded. Added them, and made std_connection_duration a
   real computed value instead of a hardcoded 0.0.
   NOTE: if you train on a mix of PCAP-imported and live-scored
   sessions, double check this list's ORDER matches whatever builds
   feature_vector for live sessions elsewhere in the codebase — position
   in the vector carries meaning, not just presence.
5. --skip-existing was action='store_true' with default=True, but the
   help text claimed --skip-existing=False would work, which isn't valid
   for store_true. Switched to BooleanOptionalAction so --no-skip-existing
   actually works.
6. Minor: sorted(set(files)) instead of list(set(files)) for
   reproducible multi-file run order; removed unused imports.

Usage:
    python manage.py import_pcap_dataset --file /tmp/monday_conn.log --label normal
    python manage.py import_pcap_dataset --file /tmp/attack_conn.log --label attack --attack-type PortScan
    python manage.py import_pcap_dataset --dir /tmp/zeek_outputs/ --label normal
    python manage.py import_pcap_dataset --file /tmp/conn.log --label normal --max-records 100000
"""

import os
import json
import logging
import uuid
import gc
import argparse
import numpy as np
from pathlib import Path
from datetime import datetime
from collections import defaultdict
from django.core.management.base import BaseCommand
from django.utils import timezone
from django.db import transaction
from django.conf import settings

logger = logging.getLogger(__name__)

# FIX 7 (new): support streaming a conn.log directly from an HTTP(S) URL
# (S3, Backblaze, Cloudflare R2, or any CDN serving a plain GET), instead
# of requiring the file to already be on local disk. This deliberately
# streams rather than downloading-then-processing, so a multi-GB import
# doesn't need 2x the disk space (raw file + resulting DB rows) — this
# matters given this server has hit 100% disk usage before.
try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


def bool_flag_action():
    """BooleanOptionalAction on Python 3.9+, giving a real --flag/--no-flag
    toggle. Falls back to 'store_true' on older Pythons."""
    return getattr(argparse, 'BooleanOptionalAction', 'store_true')


# ============================================================
# Feature Names - Must match SessionFeatures model
# FIX 4: added other_service_count, std_connection_duration,
# uses_well_known_ports, uses_high_ports — previously missing, which
# meant these 4 computed values were silently dropped, and imported
# feature_vectors were 4 dimensions short of what the model expects.
# ============================================================
FEATURE_NAMES = [
    'duration_seconds', 'time_of_day', 'day_of_week', 'is_weekend',
    'is_business_hours', 'total_bytes', 'total_packets', 'bytes_per_second',
    'packets_per_second', 'upload_download_ratio', 'packets_upload_ratio',
    'unique_dest_ips', 'unique_dest_ports', 'unique_protocols', 'unique_services',
    'tcp_count', 'udp_count', 'icmp_count', 'other_proto_count', 'tcp_ratio',
    'udp_ratio', 'http_count', 'https_count', 'dns_count', 'ssh_count',
    'other_service_count',
    'successful_connections', 'failed_connections', 'rejected_connections',
    'success_ratio', 'avg_packet_size', 'std_packet_size', 'avg_connection_duration',
    'std_connection_duration',
    'connection_rate', 'uses_well_known_ports', 'uses_high_ports',
    'port_diversity_score',
]


# ============================================================
# Zeek conn.log Parser (Streaming)
# ============================================================
class StreamingZeekParser:
    """
    Memory-efficient streaming parser for large Zeek conn.log files
    Processes file line by line without loading entire file into memory
    """

    SUCCESSFUL_STATES = {'SF', 'S1', 'S2', 'S3'}
    FAILED_STATES = {'S0', 'REJ', 'RSTOS0', 'RSTRH', 'SH', 'SHR'}
    REJECTED_STATES = {'REJ'}

    SERVICE_MAP = {
        'http': 'http', 'https': 'https', 'ssl': 'https', 'tls': 'https',
        'dns': 'dns', 'ssh': 'ssh', 'ftp': 'ftp', 'smtp': 'smtp',
        'pop3': 'pop3', 'imap': 'imap', 'telnet': 'telnet',
        'rdp': 'rdp', 'vnc': 'vnc', 'mysql': 'db', 'postgres': 'db',
    }

    def __init__(self, anonymization_salt: str = ''):
        self.salt = anonymization_salt or getattr(settings, 'ANONYMIZATION_SALT', 'default')
        self.stats = {
            'total_lines': 0,
            'parsed': 0,
            'skipped': 0,
            'errors': 0,
        }

    def hash_ip(self, ip: str) -> str:
        """Hash IP address for privacy"""
        import hashlib
        if not ip:
            return ''
        return hashlib.sha256(f"{ip}{self.salt}".encode()).hexdigest()[:32]

    def safe_float(self, val, default=0.0):
        """Safely convert to float"""
        if val is None or val == '-' or val == '':
            return default
        try:
            v = float(val)
            return default if (v != v or abs(v) == float('inf')) else v  # NaN/Inf check
        except (ValueError, TypeError):
            return default

    def safe_int(self, val, default=0):
        """Safely convert to int"""
        if val is None or val == '-' or val == '':
            return default
        try:
            return int(float(val))
        except (ValueError, TypeError):
            return default

    def parse_line(self, line: str) -> dict:
        """Parse a single conn.log JSON line"""
        self.stats['total_lines'] += 1

        line = line.strip()
        if not line or line.startswith('#'):
            self.stats['skipped'] += 1
            return None

        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            self.stats['errors'] += 1
            return None

        if not isinstance(data, dict):
            self.stats['errors'] += 1
            return None

        if 'ts' not in data or 'uid' not in data:
            self.stats['errors'] += 1
            return None

        try:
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

            record = {
                'ts': self.safe_float(data['ts']),
                'uid': str(data['uid'])[:100],
                'orig_h': orig_h,
                'resp_h': resp_h,
                'orig_h_hash': self.hash_ip(orig_h),
                'resp_h_hash': self.hash_ip(resp_h),
                'orig_p': self.safe_int(orig_p),
                'resp_p': self.safe_int(resp_p),
                'proto': str(data.get('proto', '') or '')[:20],
                'service': str(data.get('service', '') or '')[:100],
                'duration': self.safe_float(data.get('duration')),
                'orig_bytes': self.safe_int(data.get('orig_bytes', 0)),
                'resp_bytes': self.safe_int(data.get('resp_bytes', 0)),
                'conn_state': str(data.get('conn_state', '') or '')[:50],
                'orig_pkts': self.safe_int(data.get('orig_pkts', 0)),
                'resp_pkts': self.safe_int(data.get('resp_pkts', 0)),
                'orig_ip_bytes': self.safe_int(data.get('orig_ip_bytes', 0)),
                'resp_ip_bytes': self.safe_int(data.get('resp_ip_bytes', 0)),
                'missed_bytes': self.safe_int(data.get('missed_bytes', 0)),
                'history': str(data.get('history', '') or '')[:500],
            }

            self.stats['parsed'] += 1
            return record

        except Exception as e:
            self.stats['errors'] += 1
            logger.debug(f"Parse error: {e}")
            return None

    def stream_file(self, file_path: str):
        """Stream a local file line by line (memory efficient)"""
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                record = self.parse_line(line)
                if record:
                    yield record

    def stream_url(self, url: str, headers: dict = None, timeout: int = 30):
        """
        Stream a conn.log directly from an HTTP(S) URL, line by line,
        without ever writing the full file to local disk. Works with any
        CDN/object storage that serves the file via a plain GET — a
        public URL, or a presigned/signed URL (S3, R2, B2, GCS, etc. all
        support this). If your storage instead requires SDK-based request
        signing rather than a URL, this path won't work — you'd need a
        provider-specific client (e.g. boto3 for a private S3 bucket).
        """
        if not HAS_REQUESTS:
            raise RuntimeError(
                "The 'requests' package is required for --url imports. "
                "Install it with: pip install requests --break-system-packages"
            )
        with requests.get(url, headers=headers, stream=True, timeout=timeout) as response:
            response.raise_for_status()
            for line in response.iter_lines(decode_unicode=True):
                if line is None:
                    continue
                record = self.parse_line(line)
                if record:
                    yield record


# ============================================================
# Session Aggregator
# ============================================================
class SessionAggregator:
    """
    Aggregate individual connections into sessions.
    Groups connections by source IP within a time window.

    FIX 2: the original version unconditionally cleared ALL in-progress
    session data at the end of every chunk (every `chunk_size`
    connections), regardless of whether a device's session was actually
    finished. Since a device's connections can span a chunk boundary,
    this silently sliced one real session into two or more fake ones
    purely because of where the chunk boundary happened to land —
    corrupting exactly the kind of long, high-connection-count sessions
    (e.g. port scans) that matter most for attack detection.

    This version only finalizes a device's session once it can prove the
    session is closed (its last connection is more than session_timeout
    seconds before the newest timestamp seen anywhere in the stream so
    far). Each device's still-possibly-open tail is kept in memory and
    carried into the next chunk. Call flush_all() once, after the whole
    file has been read, to finalize whatever's left.
    """

    def __init__(self, session_timeout: int = 300):
        self.session_timeout = session_timeout
        self.sessions = defaultdict(list)  # device_hash -> connection dicts

    def add_connection(self, record: dict):
        """Add a connection record to the appropriate device's bucket"""
        device_key = record['orig_h_hash']
        self.sessions[device_key].append(record)

    def _split_into_subsessions(self, connections: list) -> list:
        """Split one device's connections into groups separated by session_timeout gaps."""
        connections = sorted(connections, key=lambda x: x['ts'])
        groups = [[connections[0]]]
        for conn in connections[1:]:
            gap = conn['ts'] - groups[-1][-1]['ts']
            if gap > self.session_timeout:
                groups.append([conn])
            else:
                groups[-1].append(conn)
        return groups

    def flush_completed(self, reference_ts: float) -> list:
        """
        Finalize and return every session that can be proven closed given
        the newest timestamp seen anywhere in the stream so far
        (reference_ts). Any device's still-possibly-open tail stays in
        self.sessions for the next call.
        """
        result = []
        still_open = defaultdict(list)

        for device_hash, connections in self.sessions.items():
            if not connections:
                continue

            groups = self._split_into_subsessions(connections)

            for i, group in enumerate(groups):
                is_last_group = (i == len(groups) - 1)
                gap_since_last_conn = reference_ts - group[-1]['ts']

                if is_last_group and gap_since_last_conn <= self.session_timeout:
                    # Could still grow with connections from a later chunk —
                    # don't finalize yet.
                    still_open[device_hash].extend(group)
                else:
                    # Either an earlier group (already proven closed by the
                    # gap after it) or the last group but old enough that no
                    # more connections are coming for it.
                    result.append({'device_hash': device_hash, 'connections': group})

        self.sessions = still_open
        return result

    def flush_all(self) -> list:
        """Finalize everything left, regardless of timeout. Call once, at end of file."""
        result = []
        for device_hash, connections in self.sessions.items():
            if not connections:
                continue
            for group in self._split_into_subsessions(connections):
                result.append({'device_hash': device_hash, 'connections': group})
        self.sessions = defaultdict(list)
        return result

    def clear(self):
        """Discard all accumulated, unfinalized data (used on error paths only)."""
        self.sessions.clear()


# ============================================================
# Feature Extractor for External Data
# ============================================================
class ExternalFeatureExtractor:
    """Extract ML features from a list of connection records"""

    SUCCESSFUL_STATES = {'SF', 'S1', 'S2', 'S3'}
    FAILED_STATES = {'S0', 'REJ', 'RSTOS0', 'RSTRH', 'SH', 'SHR'}
    REJECTED_STATES = {'REJ'}

    def extract(self, connections: list) -> dict:
        """Extract features from a list of connection records"""

        if not connections:
            return None

        # Timestamps
        timestamps = [c['ts'] for c in connections]
        start_ts = min(timestamps)
        end_ts = max(timestamps)
        duration = max(end_ts - start_ts, 0.001)

        # Convert timestamps to datetime for temporal features
        try:
            start_dt = datetime.fromtimestamp(start_ts)
            hour = start_dt.hour
            day = start_dt.weekday()
        except (OSError, ValueError, OverflowError):
            hour = 10
            day = 1

        # Volume
        orig_bytes_total = sum(c.get('orig_bytes', 0) for c in connections)
        resp_bytes_total = sum(c.get('resp_bytes', 0) for c in connections)
        orig_pkts_total = sum(c.get('orig_pkts', 0) for c in connections)
        resp_pkts_total = sum(c.get('resp_pkts', 0) for c in connections)

        total_bytes = orig_bytes_total + resp_bytes_total
        total_pkts = orig_pkts_total + resp_pkts_total

        # Ratios
        upload_ratio = orig_bytes_total / total_bytes if total_bytes > 0 else 0.5
        pkt_upload_ratio = orig_pkts_total / total_pkts if total_pkts > 0 else 0.5

        # Unique counts
        dest_ips = set(c['resp_h_hash'] for c in connections)
        dest_ports = set(c.get('resp_p', 0) for c in connections)
        protocols = set(c.get('proto', '') for c in connections if c.get('proto'))
        services = set(c.get('service', '') for c in connections if c.get('service'))

        # Protocol counts
        tcp_count = sum(1 for c in connections if c.get('proto', '').lower() == 'tcp')
        udp_count = sum(1 for c in connections if c.get('proto', '').lower() == 'udp')
        icmp_count = sum(1 for c in connections if c.get('proto', '').lower() == 'icmp')
        other_proto = len(connections) - tcp_count - udp_count - icmp_count

        total_conn = len(connections)
        tcp_ratio = tcp_count / total_conn if total_conn > 0 else 0
        udp_ratio = udp_count / total_conn if total_conn > 0 else 0

        # Service counts
        http_count = sum(1 for c in connections if c.get('service', '').lower() in ['http'])
        https_count = sum(1 for c in connections if c.get('service', '').lower() in ['https', 'ssl', 'tls'])
        dns_count = sum(1 for c in connections if c.get('service', '').lower() == 'dns')
        ssh_count = sum(1 for c in connections if c.get('service', '').lower() == 'ssh')
        other_service_count = float(max(
            0, len(services) - len({'http', 'https', 'ssl', 'tls', 'dns', 'ssh'} & services)
        ))

        # Connection states
        successful = sum(1 for c in connections if c.get('conn_state', '') in self.SUCCESSFUL_STATES)
        failed = sum(1 for c in connections if c.get('conn_state', '') in self.FAILED_STATES)
        rejected = sum(1 for c in connections if c.get('conn_state', '') in self.REJECTED_STATES)
        success_ratio = successful / total_conn if total_conn > 0 else 1.0

        # Packet sizes
        packet_sizes = []
        for c in connections:
            tp = (c.get('orig_pkts', 0) or 0) + (c.get('resp_pkts', 0) or 0)
            tb = (c.get('orig_bytes', 0) or 0) + (c.get('resp_bytes', 0) or 0)
            if tp > 0:
                packet_sizes.append(tb / tp)

        avg_pkt_size = float(np.mean(packet_sizes)) if packet_sizes else 0.0
        std_pkt_size = float(np.std(packet_sizes)) if packet_sizes else 0.0

        # Connection durations
        conn_durations = [c.get('duration', 0) or 0 for c in connections]
        avg_conn_duration = float(np.mean(conn_durations)) if conn_durations else 0.0
        # FIX 4 (bonus): actually compute the std instead of hardcoding 0.0
        std_conn_duration = float(np.std(conn_durations)) if conn_durations else 0.0

        # Port diversity
        port_diversity = len(dest_ports) / max(total_conn, 1)

        well_known = any(p < 1024 for p in dest_ports)
        high_ports = any(p >= 1024 for p in dest_ports)

        features = {
            'duration_seconds': float(duration),
            'time_of_day': hour,
            'day_of_week': day,
            'is_weekend': float(day >= 5),
            'is_business_hours': float(9 <= hour <= 17 and day < 5),
            'total_bytes': float(total_bytes),
            'total_packets': float(total_pkts),
            'bytes_per_second': float(total_bytes / duration),
            'packets_per_second': float(total_pkts / duration),
            'upload_download_ratio': float(min(upload_ratio, 1.0)),
            'packets_upload_ratio': float(min(pkt_upload_ratio, 1.0)),
            'unique_dest_ips': float(len(dest_ips)),
            'unique_dest_ports': float(len(dest_ports)),
            'unique_protocols': float(len(protocols)),
            'unique_services': float(len(services)),
            'tcp_count': float(tcp_count),
            'udp_count': float(udp_count),
            'icmp_count': float(icmp_count),
            'other_proto_count': float(other_proto),
            'tcp_ratio': float(tcp_ratio),
            'udp_ratio': float(udp_ratio),
            'http_count': float(http_count),
            'https_count': float(https_count),
            'dns_count': float(dns_count),
            'ssh_count': float(ssh_count),
            'other_service_count': other_service_count,
            'successful_connections': float(successful),
            'failed_connections': float(failed),
            'rejected_connections': float(rejected),
            'success_ratio': float(success_ratio),
            'avg_packet_size': float(avg_pkt_size),
            'std_packet_size': float(std_pkt_size),
            'avg_connection_duration': float(avg_conn_duration),
            'std_connection_duration': std_conn_duration,
            'connection_rate': float(total_conn / duration),
            'uses_well_known_ports': float(well_known),
            'uses_high_ports': float(high_ports),
            'port_diversity_score': float(min(port_diversity, 1.0)),
        }

        return features


# ============================================================
# Main Command
# ============================================================
class Command(BaseCommand):
    help = 'Import PCAP-derived Zeek conn.log for ML training (handles large files)'

    def add_arguments(self, parser):
        parser.add_argument(
            '--file',
            type=str,
            help='Path to a local conn.log file'
        )
        parser.add_argument(
            '--dir',
            type=str,
            help='Directory containing local conn.log files'
        )
        parser.add_argument(
            '--url',
            action='append',
            default=None,
            help='HTTP(S) URL to a conn.log file (S3/CDN/object storage). '
                 'Streamed directly, never written to local disk. Repeatable '
                 'for multiple URLs: --url URL1 --url URL2'
        )
        parser.add_argument(
            '--url-header',
            action='append',
            default=None,
            help='Extra HTTP header for --url requests, as "Key: Value" '
                 '(e.g. an Authorization header). Repeatable.'
        )
        parser.add_argument(
            '--label',
            type=str,
            choices=['normal', 'attack', 'unknown'],
            default='normal',
            help='Label for all records (default: normal)'
        )
        parser.add_argument(
            '--attack-type',
            type=str,
            default='',
            help='Attack type if label=attack (e.g., PortScan, DDoS, DoS)'
        )
        parser.add_argument(
            '--source-name',
            type=str,
            default='CIC-IDS-2017',
            help='Dataset source name'
        )
        parser.add_argument(
            '--max-records',
            type=int,
            default=100000,
            help='Maximum session records to create (default: 100000)'
        )
        parser.add_argument(
            '--chunk-size',
            type=int,
            default=50000,
            help='Connections to process per batch (default: 50000)'
        )
        parser.add_argument(
            '--session-timeout',
            type=int,
            default=300,
            help='Session timeout in seconds (default: 300)'
        )
        # FIX 5: was action='store_true' with default=True and help text
        # claiming --skip-existing=False worked -- it never did, store_true
        # doesn't accept a value. BooleanOptionalAction gives a real
        # --skip-existing / --no-skip-existing toggle.
        parser.add_argument(
            '--skip-existing',
            action=bool_flag_action(),
            default=True,
            help='Skip if source already imported (use --no-skip-existing to force re-import)'
        )
        parser.add_argument(
            '--preview',
            action='store_true',
            help='Preview first 10 records without importing'
        )
        parser.add_argument(
            '--sample-rate',
            type=float,
            default=1.0,
            help='Sample rate 0.0-1.0 (e.g., 0.1 = import 10%% of data)'
        )

    def handle(self, *args, **options):
        self.stdout.write('\n' + '='*60)
        self.stdout.write('PCAP Dataset Importer')
        self.stdout.write('='*60 + '\n')

        if options['label'] == 'attack' and not options.get('attack_type'):
            self.stdout.write(self.style.WARNING(
                'Label is "attack" but --attack-type was not set — '
                'imported sessions will have an empty attack_type in metadata.\n'
            ))

        # Find sources to process — each is a dict: {'type': 'file'|'url', 'path': ...}
        sources_to_process = self._find_sources(options)

        if not sources_to_process:
            self.stdout.write(self.style.ERROR('No files or URLs found to process'))
            return

        self.stdout.write(f'Sources to process: {len(sources_to_process)}')
        for src in sources_to_process:
            if src['type'] == 'file':
                size = os.path.getsize(src['path']) / (1024 * 1024 * 1024)
                self.stdout.write(f"  [file] {src['path']} ({size:.2f} GB)")
            else:
                size_str = self._url_size_str(src['path'], self._url_headers(options))
                self.stdout.write(f"  [url]  {src['path']} ({size_str})")

        # Preview mode
        if options['preview']:
            self._preview_source(sources_to_process[0], options)
            return

        # Check if already imported
        if options['skip_existing']:
            source_name = options['source_name']
            from apps.analysis.models import Session
            existing = Session.objects.filter(
                metadata__source=source_name,
                metadata__is_external=True
            ).count()
            if existing > 0:
                self.stdout.write(self.style.WARNING(
                    f'\nAlready imported {existing} records from {source_name}'
                    f'\nUse --no-skip-existing to re-import'
                ))
                if existing >= options['max_records']:
                    return
                options['max_records'] -= existing
                self.stdout.write(f'Will import {options["max_records"]} more records')

        # Process each file
        total_sessions = 0
        total_features = 0

        for src in sources_to_process:
            self.stdout.write(f"\nProcessing: {src['path']}")

            sessions, features = self._process_source(src, options)
            total_sessions += sessions
            total_features += features

            if total_sessions >= options['max_records']:
                self.stdout.write(f'\nReached max records limit: {options["max_records"]}')
                break

        # Final summary
        self.stdout.write('\n' + '='*60)
        self.stdout.write(self.style.SUCCESS('Import Complete!'))
        self.stdout.write('='*60)
        self.stdout.write(f'  Sessions created:  {total_sessions}')
        self.stdout.write(f'  Features created:  {total_features}')
        self.stdout.write(f'  Label:             {options["label"]}')
        self.stdout.write(f'  Source:            {options["source_name"]}')

        # Show next steps
        from apps.analysis.models import SessionFeatures
        total_available = SessionFeatures.objects.count()

        self.stdout.write(f'\n  Total features in DB: {total_available}')
        self.stdout.write('\nNext steps:')
        self.stdout.write('  python manage.py train_model --run-inference --force')

    def _find_files(self, options) -> list:
        """Find local files to process"""
        files = []

        if options.get('file'):
            path = options['file']
            if os.path.exists(path):
                files.append(path)
            else:
                self.stdout.write(self.style.ERROR(f'File not found: {path}'))

        if options.get('dir'):
            directory = options['dir']
            if os.path.exists(directory):
                for pattern in ['conn.log', '*.log', '*conn*']:
                    found = list(Path(directory).glob(pattern))
                    files.extend([str(f) for f in found if f.is_file()])

        # FIX 6: sorted() instead of a bare set() so multi-file runs process
        # files in a deterministic, reproducible order.
        return sorted(set(files))

    def _find_sources(self, options) -> list:
        """
        Find every source to process, local files and URLs alike.
        Returns a list of {'type': 'file'|'url', 'path': ...} dicts.
        """
        sources = [{'type': 'file', 'path': p} for p in self._find_files(options)]

        urls = options.get('url') or []
        if urls and not HAS_REQUESTS:
            self.stdout.write(self.style.ERROR(
                "--url was given but the 'requests' package isn't installed. "
                "Install it with: pip install requests --break-system-packages"
            ))
        else:
            for url in urls:
                sources.append({'type': 'url', 'path': url})

        return sources

    def _url_headers(self, options) -> dict:
        """Parse repeated --url-header 'Key: Value' options into a dict."""
        headers = {}
        for raw in (options.get('url_header') or []):
            if ':' not in raw:
                self.stdout.write(self.style.WARNING(
                    f'Ignoring malformed --url-header (expected "Key: Value"): {raw}'
                ))
                continue
            key, _, value = raw.partition(':')
            headers[key.strip()] = value.strip()
        return headers

    def _url_size_str(self, url: str, headers: dict) -> str:
        """Best-effort file size via a HEAD request. Many CDNs omit this for
        chunked/compressed responses, so 'unknown size' is a normal outcome."""
        if not HAS_REQUESTS:
            return 'unknown size'
        try:
            resp = requests.head(url, headers=headers, timeout=10, allow_redirects=True)
            length = resp.headers.get('Content-Length')
            if length:
                return f'{int(length) / (1024 ** 3):.2f} GB'
        except Exception:
            pass
        return 'unknown size (server did not report Content-Length)'

    def _preview_source(self, source: dict, options: dict):
        """Preview the first 10 parsed records of a file or URL source."""
        self.stdout.write(f"\nPreviewing: {source['path']}")

        parser = StreamingZeekParser()
        count = 0

        if source['type'] == 'file':
            record_iter = parser.stream_file(source['path'])
        else:
            record_iter = parser.stream_url(source['path'], headers=self._url_headers(options))

        for record in record_iter:
            if count >= 10:
                break

            self.stdout.write(f'\nRecord {count + 1}:')
            self.stdout.write(f'  ts:         {record["ts"]}')
            self.stdout.write(f'  uid:        {record["uid"]}')
            self.stdout.write(f'  proto:      {record["proto"]}')
            self.stdout.write(f'  service:    {record["service"]}')
            self.stdout.write(f'  duration:   {record["duration"]}')
            self.stdout.write(f'  orig_bytes: {record["orig_bytes"]}')
            self.stdout.write(f'  resp_bytes: {record["resp_bytes"]}')
            self.stdout.write(f'  conn_state: {record["conn_state"]}')
            self.stdout.write(f'  orig_pkts:  {record["orig_pkts"]}')
            count += 1

        self.stdout.write(f'\nParser stats: {parser.stats}')

    def _process_source(self, source: dict, options: dict) -> tuple:
        """
        Process a single conn.log source (local file or URL).
        Returns: (sessions_created, features_created)
        """
        file_path = source['path']

        if source['type'] == 'file':
            file_size_gb = os.path.getsize(file_path) / (1024 ** 3)
            self.stdout.write(f'  File size: {file_size_gb:.2f} GB')
        else:
            self.stdout.write(f'  Streaming from URL (not written to local disk)')

        parser = StreamingZeekParser()
        aggregator = SessionAggregator(
            session_timeout=options['session_timeout']
        )
        feature_extractor = ExternalFeatureExtractor()

        chunk_size = options['chunk_size']
        max_records = options['max_records']
        sample_rate = options['sample_rate']
        label = options['label']
        attack_type = options.get('attack_type', '')
        source_name = options['source_name']

        # For a URL, strip query string (presigned URLs carry auth tokens
        # there) so it doesn't end up baked into every session's metadata.
        if source['type'] == 'url':
            from urllib.parse import urlparse
            dataset_filename = os.path.basename(urlparse(file_path).path) or 'downloaded.log'
        else:
            dataset_filename = os.path.basename(file_path)

        sessions_created = 0
        features_created = 0
        connections_processed = 0
        chunk_count = 0
        max_ts_seen = None  # FIX 2: running max timestamp across the whole stream

        import random

        self.stdout.write(f'  Chunk size: {chunk_size:,} connections')
        self.stdout.write(f'  Max records: {max_records:,}')
        self.stdout.write(f'  Sample rate: {sample_rate:.0%}')
        self.stdout.write(f'  Processing...\n')

        # Stream and process in chunks — from local disk or directly from a URL
        if source['type'] == 'file':
            record_stream = parser.stream_file(file_path)
        else:
            record_stream = parser.stream_url(file_path, headers=self._url_headers(options))

        for record in record_stream:

            # Apply sample rate
            if sample_rate < 1.0 and random.random() > sample_rate:
                continue

            aggregator.add_connection(record)
            connections_processed += 1
            if max_ts_seen is None or record['ts'] > max_ts_seen:
                max_ts_seen = record['ts']

            # Process chunk when full
            if connections_processed % chunk_size == 0:
                chunk_count += 1

                # FIX 2: only pull out sessions that are provably closed;
                # still-open tails stay in the aggregator for the next chunk.
                chunk_sessions = aggregator.flush_completed(max_ts_seen)

                saved = self._save_sessions_batch(
                    chunk_sessions,
                    feature_extractor,
                    label,
                    attack_type,
                    source_name,
                    dataset_filename,
                )

                sessions_created += saved
                features_created += saved

                # Progress update
                self.stdout.write(
                    f'  Chunk {chunk_count}: '
                    f'{connections_processed:,} connections → '
                    f'{sessions_created:,} sessions created',
                    ending='\r'
                )
                self.stdout.flush()

                # No aggregator.clear() here anymore -- flush_completed()
                # already retains only the still-open tail.
                gc.collect()

                # Check max records
                if sessions_created >= max_records:
                    self.stdout.write(f'\n  Max records reached: {max_records:,}')
                    break

        # Finalize everything left over, including any still-open tails.
        if not sessions_created >= max_records:
            remaining_sessions = aggregator.flush_all()
            if remaining_sessions:
                saved = self._save_sessions_batch(
                    remaining_sessions,
                    feature_extractor,
                    label,
                    attack_type,
                    source_name,
                    dataset_filename,
                )
                sessions_created += saved
                features_created += saved

        self.stdout.write(f'\n  Parser stats: {parser.stats}')
        self.stdout.write(f'  Total connections: {connections_processed:,}')
        self.stdout.write(f'  Sessions created: {sessions_created:,}')

        return sessions_created, features_created

    @transaction.atomic
    def _save_sessions_batch(
        self,
        sessions: list,
        feature_extractor: ExternalFeatureExtractor,
        label: str,
        attack_type: str,
        source_name: str,
        dataset_file: str,
    ) -> int:
        """Save a batch of sessions to database"""
        from apps.analysis.models import Session, SessionFeatures

        session_objects = []
        feature_objects = []
        saved_count = 0

        now = timezone.now()

        for session_data in sessions:
            device_hash = session_data['device_hash']
            connections = session_data['connections']

            if not connections:
                continue

            try:
                # Extract features
                features = feature_extractor.extract(connections)
                if not features:
                    continue

                # Build feature vector
                feature_vector = [
                    float(features.get(name, 0))
                    for name in FEATURE_NAMES
                ]

                # Replace NaN/Inf
                feature_vector = [
                    0.0 if (v != v or abs(v) == float('inf')) else v
                    for v in feature_vector
                ]

                # Calculate timestamps
                start_ts = min(c['ts'] for c in connections)
                end_ts = max(c['ts'] for c in connections)

                try:
                    # FIX 3: utcfromtimestamp (not fromtimestamp) so the
                    # wall-clock value is actually UTC before we localize it.
                    # The old code used fromtimestamp() (server LOCAL time)
                    # and then localized it as UTC without correcting the
                    # value, shifting every imported timestamp by the
                    # server's UTC offset.
                    start_time = datetime.utcfromtimestamp(start_ts)
                    end_time = datetime.utcfromtimestamp(end_ts)
                except (OSError, ValueError, OverflowError):
                    start_time = now.replace(tzinfo=None)
                    end_time = now.replace(tzinfo=None)

                if start_time.tzinfo is None:
                    import pytz
                    start_time = pytz.utc.localize(start_time)
                    end_time = pytz.utc.localize(end_time)

                # Create session
                session = Session(
                    session_id=f"ext_{uuid.uuid4().hex[:16]}",
                    device_hash=device_hash,
                    # FIX 1 (critical): this was ap_id=source_name, which
                    # writes into the UUID column backing the `ap`
                    # ForeignKey and crashes bulk_create() with an
                    # "invalid input syntax for type uuid" error.
                    # ap_identifier is the actual CharField for this.
                    ap_identifier=source_name,
                    start_time=start_time,
                    end_time=end_time,
                    duration=features['duration_seconds'],
                    connection_count=len(connections),
                    bytes_up=int(features['total_bytes'] * features['upload_download_ratio']),
                    bytes_down=int(features['total_bytes'] * (1 - features['upload_download_ratio'])),
                    packets_up=int(features['total_packets'] * features['packets_upload_ratio']),
                    packets_down=int(features['total_packets'] * (1 - features['packets_upload_ratio'])),
                    failed_attempts=int(features['failed_connections']),
                    label=label,
                    label_source=f'{source_name}/{dataset_file}',
                    label_confidence=1.0,
                    dataset_source=source_name,
                    metadata={
                        'is_external': True,
                        'source': source_name,
                        'dataset_file': dataset_file,
                        'attack_type': attack_type,
                        'connection_count': len(connections),
                    }
                )

                session_objects.append(session)

                # Create feature object
                sf_data = {k: features.get(k, 0) for k in FEATURE_NAMES}

                feature_obj = SessionFeatures(
                    session=session,
                    feature_vector=feature_vector,
                    feature_names=FEATURE_NAMES,
                    extractor_version='pcap_import_v1',
                    **sf_data
                )

                feature_objects.append(feature_obj)
                saved_count += 1

            except Exception as e:
                logger.debug(f"Error processing session: {e}")
                continue

        # Bulk create sessions, then features (features reference sessions
        # via FK, so sessions must exist first — both happen inside this
        # same atomic transaction, so they're visible to each other).
        if session_objects:
            Session.objects.bulk_create(session_objects, ignore_conflicts=True)

        if feature_objects:
            SessionFeatures.objects.bulk_create(feature_objects, ignore_conflicts=True)

        return saved_count