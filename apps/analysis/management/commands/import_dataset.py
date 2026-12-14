"""
Import external cybersecurity datasets into the system
Usage: python manage.py import_dataset --dataset cic2017 --dir /path/to/data
       python manage.py import_dataset --file conn.log --format zeek --label attack
"""
import os
import csv
import json
import logging
import uuid
import numpy as np
import pandas as pd
from pathlib import Path
from django.core.management.base import BaseCommand
from django.utils import timezone
from django.conf import settings

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = 'Import external cybersecurity datasets for ML training'
    
    def add_arguments(self, parser):
        parser.add_argument(
            '--dataset',
            type=str,
            choices=['cic2017', 'nsl_kdd', 'unsw_nb15', 'zeek', 'custom'],
            help='Type of dataset to import'
        )
        parser.add_argument(
            '--dir',
            type=str,
            help='Directory containing dataset files'
        )
        parser.add_argument(
            '--file',
            type=str,
            help='Single file to import'
        )
        parser.add_argument(
            '--format',
            type=str,
            choices=['zeek', 'csv', 'pcap'],
            default='csv',
            help='File format'
        )
        parser.add_argument(
            '--label',
            type=str,
            choices=['normal', 'attack', 'auto'],
            default='auto',
            help='Label to assign (auto=detect from dataset)'
        )
        parser.add_argument(
            '--max-records',
            type=int,
            default=50000,
            help='Maximum records to import (default: 50000)'
        )
        parser.add_argument(
            '--preview',
            action='store_true',
            help='Preview dataset without importing'
        )
    
    def handle(self, *args, **options):
        self.stdout.write('\n' + '='*60)
        self.stdout.write('External Dataset Importer')
        self.stdout.write('='*60 + '\n')
        
        dataset_type = options['dataset']
        
        if dataset_type == 'cic2017':
            self._import_cic2017(options)
        elif dataset_type == 'nsl_kdd':
            self._import_nsl_kdd(options)
        elif dataset_type == 'unsw_nb15':
            self._import_unsw_nb15(options)
        elif dataset_type == 'zeek' or options.get('format') == 'zeek':
            self._import_zeek(options)
        elif options.get('file'):
            self._import_csv(options)
        else:
            self.stdout.write(self.style.ERROR('Specify --dataset or --file'))
    
    # ==========================================
    # CIC-IDS-2017 Importer
    # ==========================================
    def _import_cic2017(self, options):
        """
        Import CIC-IDS-2017 dataset
        
        CSV columns include:
        Flow Duration, Total Fwd Packets, Total Backward Packets,
        Total Length of Fwd Packets, Total Length of Bwd Packets,
        Fwd Packet Length Max, ... Label
        """
        data_dir = options.get('dir', '')
        
        if not data_dir or not os.path.exists(data_dir):
            self.stdout.write(self.style.ERROR(
                f'Directory not found: {data_dir}'
                '\nDownload CIC-IDS-2017 from: https://www.unb.ca/cic/datasets/ids-2017.html'
                '\nThen run: python manage.py import_dataset --dataset cic2017 --dir /path/to/csv/files'
            ))
            return
        
        # CIC-IDS-2017 label mapping
        LABEL_MAPPING = {
            'BENIGN': 'normal',
            'DDoS': 'attack',
            'DoS Hulk': 'attack',
            'DoS GoldenEye': 'attack',
            'DoS slowloris': 'attack',
            'DoS Slowhttptest': 'attack',
            'Heartbleed': 'attack',
            'FTP-Patator': 'attack',
            'SSH-Patator': 'attack',
            'Web Attack – Brute Force': 'attack',
            'Web Attack – XSS': 'attack',
            'Web Attack – Sql Injection': 'attack',
            'Infiltration': 'attack',
            'Bot': 'attack',
            'PortScan': 'attack',
        }
        
        # CIC-IDS-2017 to our feature mapping
        CIC_FEATURE_MAP = {
            'Flow Duration': 'duration_seconds',
            'Total Fwd Packets': 'packets_up',
            'Total Backward Packets': 'packets_down',
            'Total Length of Fwd Packets': 'bytes_up',
            'Total Length of Bwd Packets': 'bytes_down',
            'Fwd Packet Length Mean': 'avg_packet_size_fwd',
            'Bwd Packet Length Mean': 'avg_packet_size_bwd',
            'Flow Bytes/s': 'bytes_per_second',
            'Flow Packets/s': 'packets_per_second',
            'Flow IAT Mean': 'inter_arrival_time_mean',
            'Flow IAT Std': 'inter_arrival_time_std',
            'Fwd IAT Mean': 'fwd_iat_mean',
            'Bwd IAT Mean': 'bwd_iat_mean',
            'Active Mean': 'active_mean',
            'Idle Mean': 'idle_mean',
            'SYN Flag Count': 'syn_count',
            'ACK Flag Count': 'ack_count',
            'RST Flag Count': 'rst_count',
            'PSH Flag Count': 'psh_count',
            'URG Flag Count': 'urg_count',
            'Down/Up Ratio': 'upload_download_ratio',
            'Avg Packet Size': 'avg_packet_size',
            'Destination Port': 'resp_p',
            'Label': 'label',
        }
        
        total_imported = 0
        total_normal = 0
        total_attack = 0
        
        # Find CSV files
        csv_files = list(Path(data_dir).glob('*.csv'))
        
        if not csv_files:
            self.stdout.write(self.style.ERROR(f'No CSV files found in: {data_dir}'))
            return
        
        self.stdout.write(f'Found {len(csv_files)} CSV files')
        
        for csv_file in csv_files:
            self.stdout.write(f'\nProcessing: {csv_file.name}')
            
            try:
                # Read CSV in chunks for memory efficiency
                chunk_size = 10000
                max_records = options.get('max_records', 50000)
                
                for chunk in pd.read_csv(csv_file, chunksize=chunk_size, low_memory=False):
                    if total_imported >= max_records:
                        break
                    
                    # Clean column names
                    chunk.columns = chunk.columns.str.strip()
                    
                    # Check if Label column exists
                    if 'Label' not in chunk.columns:
                        self.stdout.write(self.style.WARNING(f'  No Label column found'))
                        continue
                    
                    # Preview mode
                    if options.get('preview'):
                        self.stdout.write(f'\n  Columns: {list(chunk.columns[:10])}...')
                        self.stdout.write(f'  Labels: {chunk["Label"].value_counts().to_dict()}')
                        self.stdout.write(f'  Shape: {chunk.shape}')
                        return
                    
                    # Process each row
                    for _, row in chunk.iterrows():
                        if total_imported >= max_records:
                            break
                        
                        try:
                            # Get label
                            raw_label = str(row.get('Label', 'BENIGN')).strip()
                            label = LABEL_MAPPING.get(raw_label, 'normal')
                            attack_type = raw_label if label == 'attack' else ''
                            
                            # Extract features
                            features = self._extract_cic2017_features(row)
                            
                            if features:
                                self._create_external_session(
                                    features=features,
                                    label=label,
                                    attack_type=attack_type,
                                    source_name='CIC-IDS-2017',
                                    dataset_file=csv_file.name
                                )
                                total_imported += 1
                                
                                if label == 'normal':
                                    total_normal += 1
                                else:
                                    total_attack += 1
                        
                        except Exception as e:
                            logger.debug(f'Row error: {e}')
                            continue
                
                self.stdout.write(
                    f'  Processed: {total_imported} records so far'
                )
            
            except Exception as e:
                self.stdout.write(self.style.ERROR(f'  Error: {e}'))
                continue
        
        # Summary
        self.stdout.write(self.style.SUCCESS(f'\n✓ CIC-IDS-2017 import complete!'))
        self.stdout.write(f'  Total imported: {total_imported}')
        self.stdout.write(f'  Normal traffic: {total_normal}')
        self.stdout.write(f'  Attack traffic: {total_attack}')
    
    def _extract_cic2017_features(self, row) -> dict:
        """Extract and normalize CIC-IDS-2017 features to our format"""
        
        def safe_float(val, default=0.0):
            try:
                v = float(val)
                if np.isnan(v) or np.isinf(v):
                    return default
                return v
            except (ValueError, TypeError):
                return default
        
        # Duration - CIC uses microseconds
        duration_us = safe_float(row.get('Flow Duration', 0))
        duration_s = duration_us / 1_000_000  # Convert to seconds
        
        # Packet counts
        fwd_pkts = safe_float(row.get('Total Fwd Packets', 0))
        bwd_pkts = safe_float(row.get('Total Backward Packets', 0))
        total_pkts = fwd_pkts + bwd_pkts
        
        # Byte counts
        fwd_bytes = safe_float(row.get('Total Length of Fwd Packets', 0))
        bwd_bytes = safe_float(row.get('Total Length of Bwd Packets', 0))
        total_bytes = fwd_bytes + bwd_bytes
        
        # Ratios
        upload_ratio = fwd_bytes / total_bytes if total_bytes > 0 else 0.5
        pkt_upload_ratio = fwd_pkts / total_pkts if total_pkts > 0 else 0.5
        
        # Rates
        bytes_per_sec = safe_float(row.get('Flow Bytes/s', 0))
        pkts_per_sec = safe_float(row.get('Flow Packets/s', 0))
        
        # Destination port
        dest_port = int(safe_float(row.get('Destination Port', 0)))
        
        # Determine service from port
        service_map = {
            80: 'http', 443: 'https', 8080: 'http',
            22: 'ssh', 23: 'telnet', 21: 'ftp',
            53: 'dns', 25: 'smtp', 110: 'pop3', 143: 'imap',
            3306: 'mysql', 5432: 'postgres', 27017: 'mongodb',
            3389: 'rdp', 5900: 'vnc',
        }
        service = service_map.get(dest_port, 'other')
        
        # Protocol
        protocol_num = int(safe_float(row.get('Protocol', 6)))
        proto_map = {6: 'tcp', 17: 'udp', 1: 'icmp'}
        proto = proto_map.get(protocol_num, 'tcp')
        
        # Connection flags
        syn_count = safe_float(row.get('SYN Flag Count', 0))
        rst_count = safe_float(row.get('RST Flag Count', 0))
        ack_count = safe_float(row.get('ACK Flag Count', 0))
        
        # Average packet size
        avg_pkt_size = safe_float(row.get('Avg Packet Size', 0))
        if avg_pkt_size == 0 and total_pkts > 0:
            avg_pkt_size = total_bytes / total_pkts
        
        # Build normalized feature vector (matching our SessionFeatures model)
        features = {
            # Temporal
            'duration_seconds': max(duration_s, 0.001),
            'time_of_day': 10,  # Default business hours
            'day_of_week': 1,
            'is_weekend': False,
            'is_business_hours': True,
            
            # Volume
            'total_bytes': int(total_bytes),
            'total_packets': int(total_pkts),
            'bytes_per_second': min(bytes_per_sec, 1e12),
            'packets_per_second': min(pkts_per_sec, 1e9),
            
            # Directionality
            'upload_download_ratio': min(max(upload_ratio, 0), 1),
            'packets_upload_ratio': min(max(pkt_upload_ratio, 0), 1),
            
            # Connection patterns (estimated from single flow)
            'unique_dest_ips': 1,
            'unique_dest_ports': 1,
            'unique_protocols': 1,
            'unique_services': 1,
            
            # Protocol distribution
            'tcp_count': int(total_pkts) if proto == 'tcp' else 0,
            'udp_count': int(total_pkts) if proto == 'udp' else 0,
            'icmp_count': int(total_pkts) if proto == 'icmp' else 0,
            'other_proto_count': 0,
            'tcp_ratio': 1.0 if proto == 'tcp' else 0.0,
            'udp_ratio': 1.0 if proto == 'udp' else 0.0,
            
            # Service distribution
            'http_count': int(total_pkts) if service == 'http' else 0,
            'https_count': int(total_pkts) if service == 'https' else 0,
            'dns_count': int(total_pkts) if service == 'dns' else 0,
            'ssh_count': int(total_pkts) if service == 'ssh' else 0,
            'other_service_count': int(total_pkts) if service == 'other' else 0,
            
            # Connection states
            'successful_connections': 1 if rst_count == 0 else 0,
            'failed_connections': 1 if rst_count > 0 else 0,
            'rejected_connections': 1 if rst_count > 0 else 0,
            'success_ratio': 1.0 if rst_count == 0 else 0.0,
            
            # Behavioral
            'avg_packet_size': avg_pkt_size,
            'std_packet_size': safe_float(row.get('Packet Length Std', 0)),
            'avg_connection_duration': duration_s,
            'std_connection_duration': 0.0,
            'connection_rate': pkts_per_sec,
            
            # Port features
            'uses_well_known_ports': dest_port < 1024,
            'uses_high_ports': dest_port >= 1024,
            'port_diversity_score': 0.01,
            
            # CIC-specific features (stored in metadata)
            '_cic_specific': {
                'syn_flag_count': syn_count,
                'rst_flag_count': rst_count,
                'ack_flag_count': ack_count,
                'fwd_iat_mean': safe_float(row.get('Fwd IAT Mean', 0)),
                'bwd_iat_mean': safe_float(row.get('Bwd IAT Mean', 0)),
                'flow_iat_mean': safe_float(row.get('Flow IAT Mean', 0)),
                'flow_iat_std': safe_float(row.get('Flow IAT Std', 0)),
                'dest_port': dest_port,
                'protocol': proto,
            }
        }
        
        return features
    
    # ==========================================
    # NSL-KDD Importer
    # ==========================================
    def _import_nsl_kdd(self, options):
        """Import NSL-KDD dataset"""
        data_dir = options.get('dir', '')
        
        if not data_dir or not os.path.exists(data_dir):
            self.stdout.write(self.style.ERROR(
                f'Directory not found: {data_dir}'
                '\nDownload NSL-KDD from:'
                '\n  https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain+.txt'
                '\n  https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest+.txt'
            ))
            return
        
        # NSL-KDD columns
        NSL_KDD_COLUMNS = [
            'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
            'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
            'num_compromised', 'root_shell', 'su_attempted', 'num_root', 'num_file_creations',
            'num_shells', 'num_access_files', 'num_outbound_cmds', 'is_host_login',
            'is_guest_login', 'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
            'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate',
            'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
            'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
            'dst_host_srv_diff_host_rate', 'dst_host_serror_rate', 'dst_host_srv_serror_rate',
            'dst_host_rerror_rate', 'dst_host_srv_rerror_rate', 'attack_type', 'difficulty_level'
        ]
        
        # NSL-KDD attack categories
        ATTACK_CATEGORIES = {
            'normal': 'normal',
            # DoS attacks
            'back': 'attack', 'land': 'attack', 'neptune': 'attack',
            'pod': 'attack', 'smurf': 'attack', 'teardrop': 'attack',
            'apache2': 'attack', 'udpstorm': 'attack', 'processtable': 'attack',
            # Probe attacks
            'ipsweep': 'attack', 'nmap': 'attack', 'portsweep': 'attack',
            'satan': 'attack', 'mscan': 'attack', 'saint': 'attack',
            # R2L attacks
            'ftp_write': 'attack', 'guess_passwd': 'attack', 'imap': 'attack',
            'multihop': 'attack', 'phf': 'attack', 'spy': 'attack',
            'warezclient': 'attack', 'warezmaster': 'attack',
            # U2R attacks
            'buffer_overflow': 'attack', 'loadmodule': 'attack',
            'perl': 'attack', 'rootkit': 'attack',
        }
        
        # Find data files
        data_files = list(Path(data_dir).glob('*.txt')) + list(Path(data_dir).glob('*.csv'))
        
        if not data_files:
            self.stdout.write(self.style.ERROR(f'No files found in: {data_dir}'))
            return
        
        total_imported = 0
        total_normal = 0
        total_attack = 0
        max_records = options.get('max_records', 50000)
        
        for data_file in data_files:
            self.stdout.write(f'\nProcessing: {data_file.name}')
            
            try:
                df = pd.read_csv(data_file, names=NSL_KDD_COLUMNS, header=None)
                
                if options.get('preview'):
                    self.stdout.write(f'  Shape: {df.shape}')
                    self.stdout.write(f'  Attack types: {df["attack_type"].value_counts().head(10).to_dict()}')
                    return
                
                for _, row in df.iterrows():
                    if total_imported >= max_records:
                        break
                    
                    try:
                        attack_type = str(row.get('attack_type', 'normal')).strip().lower()
                        label = ATTACK_CATEGORIES.get(attack_type, 'normal')
                        
                        features = self._extract_nsl_kdd_features(row)
                        
                        if features:
                            self._create_external_session(
                                features=features,
                                label=label,
                                attack_type=attack_type if label == 'attack' else '',
                                source_name='NSL-KDD',
                                dataset_file=data_file.name
                            )
                            total_imported += 1
                            
                            if label == 'normal':
                                total_normal += 1
                            else:
                                total_attack += 1
                    
                    except Exception as e:
                        logger.debug(f'Row error: {e}')
                        continue
                
                self.stdout.write(f'  Processed: {total_imported} records')
            
            except Exception as e:
                self.stdout.write(self.style.ERROR(f'  Error: {e}'))
        
        self.stdout.write(self.style.SUCCESS(f'\n✓ NSL-KDD import complete!'))
        self.stdout.write(f'  Total: {total_imported} | Normal: {total_normal} | Attack: {total_attack}')
    
    def _extract_nsl_kdd_features(self, row) -> dict:
        """Extract NSL-KDD features and map to our format"""
        
        def safe_float(val, default=0.0):
            try:
                v = float(val)
                return default if (np.isnan(v) or np.isinf(v)) else v
            except (ValueError, TypeError):
                return default
        
        duration = safe_float(row.get('duration', 0))
        src_bytes = safe_float(row.get('src_bytes', 0))
        dst_bytes = safe_float(row.get('dst_bytes', 0))
        total_bytes = src_bytes + dst_bytes
        
        protocol = str(row.get('protocol_type', 'tcp')).lower()
        service = str(row.get('service', 'other')).lower()
        flag = str(row.get('flag', 'SF')).upper()
        
        # Connection state
        is_successful = flag in ['SF', 'S0']
        is_failed = flag in ['REJ', 'RSTO', 'RSTOS0', 'S1', 'S2', 'S3']
        
        # Error rates
        serror_rate = safe_float(row.get('serror_rate', 0))
        rerror_rate = safe_float(row.get('rerror_rate', 0))
        
        features = {
            'duration_seconds': max(duration, 0.001),
            'time_of_day': 10,
            'day_of_week': 1,
            'is_weekend': False,
            'is_business_hours': True,
            'total_bytes': int(total_bytes),
            'total_packets': int(safe_float(row.get('count', 1))),
            'bytes_per_second': total_bytes / max(duration, 0.001),
            'packets_per_second': safe_float(row.get('count', 1)) / max(duration, 0.001),
            'upload_download_ratio': src_bytes / total_bytes if total_bytes > 0 else 0.5,
            'packets_upload_ratio': 0.5,
            'unique_dest_ips': int(safe_float(row.get('dst_host_count', 1))),
            'unique_dest_ports': int(safe_float(row.get('dst_host_srv_count', 1))),
            'unique_protocols': 1,
            'unique_services': 1,
            'tcp_count': 1 if protocol == 'tcp' else 0,
            'udp_count': 1 if protocol == 'udp' else 0,
            'icmp_count': 1 if protocol == 'icmp' else 0,
            'other_proto_count': 0,
            'tcp_ratio': 1.0 if protocol == 'tcp' else 0.0,
            'udp_ratio': 1.0 if protocol == 'udp' else 0.0,
            'http_count': 1 if service == 'http' else 0,
            'https_count': 1 if service == 'https' else 0,
            'dns_count': 1 if service == 'domain' else 0,
            'ssh_count': 1 if service == 'ssh' else 0,
            'other_service_count': 1 if service not in ['http', 'https', 'domain', 'ssh'] else 0,
            'successful_connections': 1 if is_successful else 0,
            'failed_connections': 1 if is_failed else 0,
            'rejected_connections': 1 if flag == 'REJ' else 0,
            'success_ratio': 1.0 - serror_rate - rerror_rate,
            'avg_packet_size': total_bytes / max(safe_float(row.get('count', 1)), 1),
            'std_packet_size': 0.0,
            'avg_connection_duration': duration,
            'std_connection_duration': 0.0,
            'connection_rate': safe_float(row.get('count', 1)) / max(duration, 0.001),
            'uses_well_known_ports': True,
            'uses_high_ports': False,
            'port_diversity_score': safe_float(row.get('diff_srv_rate', 0)),
        }
        
        return features
    
    # ==========================================
    # UNSW-NB15 Importer
    # ==========================================
    def _import_unsw_nb15(self, options):
        """Import UNSW-NB15 dataset"""
        data_dir = options.get('dir', '')
        
        if not data_dir or not os.path.exists(data_dir):
            self.stdout.write(self.style.ERROR(
                f'Directory not found: {data_dir}'
                '\nDownload from: https://research.unsw.edu.au/projects/unsw-nb15-dataset'
            ))
            return
        
        # UNSW-NB15 attack categories
        ATTACK_CATEGORIES = {
            'Normal': 'normal',
            'Fuzzers': 'attack',
            'Analysis': 'attack',
            'Backdoors': 'attack',
            'DoS': 'attack',
            'Exploits': 'attack',
            'Generic': 'attack',
            'Reconnaissance': 'attack',
            'Shellcode': 'attack',
            'Worms': 'attack',
        }
        
        csv_files = list(Path(data_dir).glob('*.csv'))
        
        if not csv_files:
            self.stdout.write(self.style.ERROR(f'No CSV files in: {data_dir}'))
            return
        
        total_imported = 0
        total_normal = 0
        total_attack = 0
        max_records = options.get('max_records', 50000)
        
        for csv_file in csv_files:
            self.stdout.write(f'\nProcessing: {csv_file.name}')
            
            try:
                for chunk in pd.read_csv(csv_file, chunksize=5000, low_memory=False):
                    if total_imported >= max_records:
                        break
                    
                    chunk.columns = chunk.columns.str.strip()
                    
                    # Detect label column
                    label_col = None
                    for col in ['attack_cat', 'label', 'Label', 'Attack Category']:
                        if col in chunk.columns:
                            label_col = col
                            break
                    
                    if not label_col:
                        self.stdout.write(self.style.WARNING('  No label column found, assuming normal'))
                    
                    if options.get('preview'):
                        self.stdout.write(f'  Columns: {list(chunk.columns)}')
                        if label_col:
                            self.stdout.write(f'  Labels: {chunk[label_col].value_counts().to_dict()}')
                        return
                    
                    for _, row in chunk.iterrows():
                        if total_imported >= max_records:
                            break
                        
                        try:
                            if label_col:
                                raw_label = str(row.get(label_col, 'Normal')).strip()
                                label = ATTACK_CATEGORIES.get(raw_label, 'normal')
                                attack_type = raw_label if label == 'attack' else ''
                            else:
                                label = 'normal'
                                attack_type = ''
                            
                            features = self._extract_unsw_nb15_features(row)
                            
                            if features:
                                self._create_external_session(
                                    features=features,
                                    label=label,
                                    attack_type=attack_type,
                                    source_name='UNSW-NB15',
                                    dataset_file=csv_file.name
                                )
                                total_imported += 1
                                
                                if label == 'normal':
                                    total_normal += 1
                                else:
                                    total_attack += 1
                        
                        except Exception as e:
                            logger.debug(f'Row error: {e}')
                            continue
            
            except Exception as e:
                self.stdout.write(self.style.ERROR(f'  Error: {e}'))
        
        self.stdout.write(self.style.SUCCESS(f'\n✓ UNSW-NB15 import complete!'))
        self.stdout.write(f'  Total: {total_imported} | Normal: {total_normal} | Attack: {total_attack}')
    
    def _extract_unsw_nb15_features(self, row) -> dict:
        """Extract UNSW-NB15 features"""
        
        def safe_float(val, default=0.0):
            try:
                v = float(val)
                return default if (np.isnan(v) or np.isinf(v)) else v
            except (ValueError, TypeError):
                return default
        
        duration = safe_float(row.get('dur', 0))
        src_bytes = safe_float(row.get('sbytes', 0))
        dst_bytes = safe_float(row.get('dbytes', 0))
        total_bytes = src_bytes + dst_bytes
        src_pkts = safe_float(row.get('spkts', 0))
        dst_pkts = safe_float(row.get('dpkts', 0))
        total_pkts = src_pkts + dst_pkts
        
        proto = str(row.get('proto', 'tcp')).lower()
        service = str(row.get('service', '-')).lower().replace('-', 'other')
        state = str(row.get('state', 'FIN')).upper()
        
        is_successful = state in ['FIN', 'CON']
        
        features = {
            'duration_seconds': max(duration, 0.001),
            'time_of_day': 10,
            'day_of_week': 1,
            'is_weekend': False,
            'is_business_hours': True,
            'total_bytes': int(total_bytes),
            'total_packets': int(total_pkts),
            'bytes_per_second': total_bytes / max(duration, 0.001),
            'packets_per_second': total_pkts / max(duration, 0.001),
            'upload_download_ratio': src_bytes / total_bytes if total_bytes > 0 else 0.5,
            'packets_upload_ratio': src_pkts / total_pkts if total_pkts > 0 else 0.5,
            'unique_dest_ips': 1,
            'unique_dest_ports': 1,
            'unique_protocols': 1,
            'unique_services': 1,
            'tcp_count': int(total_pkts) if proto == 'tcp' else 0,
            'udp_count': int(total_pkts) if proto == 'udp' else 0,
            'icmp_count': int(total_pkts) if proto == 'icmp' else 0,
            'other_proto_count': 0,
            'tcp_ratio': 1.0 if proto == 'tcp' else 0.0,
            'udp_ratio': 1.0 if proto == 'udp' else 0.0,
            'http_count': int(total_pkts) if 'http' in service else 0,
            'https_count': int(total_pkts) if 'https' in service else 0,
            'dns_count': int(total_pkts) if 'dns' in service else 0,
            'ssh_count': int(total_pkts) if 'ssh' in service else 0,
            'other_service_count': 0,
            'successful_connections': 1 if is_successful else 0,
            'failed_connections': 0 if is_successful else 1,
            'rejected_connections': 1 if state == 'RST' else 0,
            'success_ratio': 1.0 if is_successful else 0.0,
            'avg_packet_size': total_bytes / total_pkts if total_pkts > 0 else 0,
            'std_packet_size': 0.0,
            'avg_connection_duration': duration,
            'std_connection_duration': 0.0,
            'connection_rate': total_pkts / max(duration, 0.001),
            'uses_well_known_ports': int(safe_float(row.get('dport', 0))) < 1024,
            'uses_high_ports': int(safe_float(row.get('dport', 0))) >= 1024,
            'port_diversity_score': 0.01,
        }
        
        return features
    
    # ==========================================
    # Zeek conn.log Importer
    # ==========================================
    def _import_zeek(self, options):
        """Import Zeek conn.log with manual labels"""
        from apps.collector.parsers import ZeekConnLogParser
        
        file_path = options.get('file', '')
        label = options.get('label', 'normal')
        
        if not file_path or not os.path.exists(file_path):
            self.stdout.write(self.style.ERROR(f'File not found: {file_path}'))
            return
        
        self.stdout.write(f'Importing Zeek log: {file_path}')
        self.stdout.write(f'Label: {label}')
        
        parser = ZeekConnLogParser()
        
        total_imported = 0
        max_records = options.get('max_records', 50000)
        
        for record in parser.parse_file(file_path):
            if total_imported >= max_records:
                break
            
            try:
                features = self._extract_zeek_features(record)
                
                if features:
                    self._create_external_session(
                        features=features,
                        label=label,
                        attack_type='' if label == 'normal' else 'unknown',
                        source_name='External Zeek',
                        dataset_file=os.path.basename(file_path)
                    )
                    total_imported += 1
            
            except Exception as e:
                logger.debug(f'Record error: {e}')
                continue
        
        self.stdout.write(self.style.SUCCESS(f'\n✓ Zeek import complete: {total_imported} records'))
    
    def _extract_zeek_features(self, record: dict) -> dict:
        """Extract features from Zeek conn.log record"""
        
        duration = float(record.get('duration') or 0)
        orig_bytes = int(record.get('orig_bytes') or 0)
        resp_bytes = int(record.get('resp_bytes') or 0)
        orig_pkts = int(record.get('orig_pkts') or 0)
        resp_pkts = int(record.get('resp_pkts') or 0)
        
        total_bytes = orig_bytes + resp_bytes
        total_pkts = orig_pkts + resp_pkts
        proto = str(record.get('proto') or 'tcp').lower()
        service = str(record.get('service') or 'other').lower()
        conn_state = str(record.get('conn_state') or 'OTH').upper()
        
        SUCCESSFUL_STATES = {'SF', 'S1', 'S2', 'S3'}
        is_successful = conn_state in SUCCESSFUL_STATES
        is_rejected = conn_state == 'REJ'
        
        features = {
            'duration_seconds': max(duration, 0.001),
            'time_of_day': 10,
            'day_of_week': 1,
            'is_weekend': False,
            'is_business_hours': True,
            'total_bytes': total_bytes,
            'total_packets': total_pkts,
            'bytes_per_second': total_bytes / max(duration, 0.001),
            'packets_per_second': total_pkts / max(duration, 0.001),
            'upload_download_ratio': orig_bytes / total_bytes if total_bytes > 0 else 0.5,
            'packets_upload_ratio': orig_pkts / total_pkts if total_pkts > 0 else 0.5,
            'unique_dest_ips': 1,
            'unique_dest_ports': 1,
            'unique_protocols': 1,
            'unique_services': 1,
            'tcp_count': total_pkts if proto == 'tcp' else 0,
            'udp_count': total_pkts if proto == 'udp' else 0,
            'icmp_count': total_pkts if proto == 'icmp' else 0,
            'other_proto_count': 0,
            'tcp_ratio': 1.0 if proto == 'tcp' else 0.0,
            'udp_ratio': 1.0 if proto == 'udp' else 0.0,
            'http_count': total_pkts if service == 'http' else 0,
            'https_count': total_pkts if service in ['https', 'ssl'] else 0,
            'dns_count': total_pkts if service == 'dns' else 0,
            'ssh_count': total_pkts if service == 'ssh' else 0,
            'other_service_count': 0,
            'successful_connections': 1 if is_successful else 0,
            'failed_connections': 0 if is_successful else 1,
            'rejected_connections': 1 if is_rejected else 0,
            'success_ratio': 1.0 if is_successful else 0.0,
            'avg_packet_size': total_bytes / total_pkts if total_pkts > 0 else 0,
            'std_packet_size': 0.0,
            'avg_connection_duration': duration,
            'std_connection_duration': 0.0,
            'connection_rate': 1.0,
            'uses_well_known_ports': int(record.get('resp_p') or 0) < 1024,
            'uses_high_ports': int(record.get('resp_p') or 0) >= 1024,
            'port_diversity_score': 0.01,
        }
        
        return features
    
    # ==========================================
    # Helper: Create Session from External Data
    # ==========================================
    def _create_external_session(
        self,
        features: dict,
        label: str,
        attack_type: str,
        source_name: str,
        dataset_file: str
    ):
        """Create a Session and SessionFeatures from external data"""
        from apps.analysis.models import Session, SessionFeatures
        
        FEATURE_NAMES = [
            'duration_seconds', 'time_of_day', 'day_of_week', 'is_weekend',
            'is_business_hours', 'total_bytes', 'total_packets', 'bytes_per_second',
            'packets_per_second', 'upload_download_ratio', 'packets_upload_ratio',
            'unique_dest_ips', 'unique_dest_ports', 'unique_protocols', 'unique_services',
            'tcp_count', 'udp_count', 'icmp_count', 'other_proto_count', 'tcp_ratio',
            'udp_ratio', 'http_count', 'https_count', 'dns_count', 'ssh_count',
            'successful_connections', 'failed_connections', 'rejected_connections',
            'success_ratio', 'avg_packet_size', 'std_packet_size', 'avg_connection_duration',
            'connection_rate', 'port_diversity_score',
        ]
        
        # Remove private metadata keys
        clean_features = {k: v for k, v in features.items() if not k.startswith('_')}
        
        # Build feature vector in correct order
        feature_vector = []
        for name in FEATURE_NAMES:
            val = clean_features.get(name, 0)
            try:
                fval = float(val)
                if np.isnan(fval) or np.isinf(fval):
                    fval = 0.0
            except (ValueError, TypeError):
                fval = 0.0
            feature_vector.append(fval)
        
        now = timezone.now()
        duration = clean_features.get('duration_seconds', 1)
        
        # Create session
        session = Session.objects.create(
            session_id=f"ext_{uuid.uuid4().hex[:16]}",
            device_hash=f"ext_{uuid.uuid4().hex[:8]}",
            ap_id=source_name,
            start_time=now,
            end_time=now,
            duration=duration,
            connection_count=1,
            bytes_up=int(clean_features.get('total_bytes', 0) * clean_features.get('upload_download_ratio', 0.5)),
            bytes_down=int(clean_features.get('total_bytes', 0) * (1 - clean_features.get('upload_download_ratio', 0.5))),
            label=label,
            label_source=f'{source_name} - {dataset_file}',
            label_confidence=1.0,
            metadata={
                'source': source_name,
                'dataset_file': dataset_file,
                'attack_type': attack_type,
                'is_external': True,
            }
        )
        
        # Create session features
        sf_data = {k: clean_features.get(k, 0) for k in FEATURE_NAMES}
        
        SessionFeatures.objects.create(
            session=session,
            feature_vector=feature_vector,
            feature_names=FEATURE_NAMES,
            extractor_version=f'external_{source_name.lower().replace(" ", "_")}',
            **sf_data
        )