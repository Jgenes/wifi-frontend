"""
Download external cybersecurity datasets for ML training
Usage: python manage.py download_datasets --dataset cic2017
"""
import os
import logging
import hashlib
from pathlib import Path
from django.core.management.base import BaseCommand
from django.conf import settings

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = 'Download external cybersecurity datasets for ML training'
    
    # Dataset registry
    DATASETS = {
        'cic2017_sample': {
            'name': 'CIC-IDS-2017 Sample',
            'description': 'Sample of CIC-IDS-2017 dataset (CSV features)',
            'type': 'csv',
            'urls': [
                'https://raw.githubusercontent.com/western-clark-cic2017/sample/main/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv',
            ],
            'files': ['Friday-WorkingHours.csv'],
            'size': '~50MB',
            'attack_types': ['DDoS', 'DoS', 'PortScan', 'Bot', 'Infiltration'],
        },
        'nsl_kdd': {
            'name': 'NSL-KDD Dataset',
            'description': 'Improved version of KDD Cup 99',
            'type': 'csv',
            'urls': [
                'https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain+.txt',
                'https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest+.txt',
            ],
            'files': ['KDDTrain+.txt', 'KDDTest+.txt'],
            'size': '~25MB',
            'attack_types': ['DoS', 'R2L', 'U2R', 'Probe'],
        },
        'unsw_nb15': {
            'name': 'UNSW-NB15 Dataset',
            'description': 'Modern network intrusion dataset',
            'type': 'csv',
            'urls': [
                'https://research.unsw.edu.au/projects/unsw-nb15-dataset',
            ],
            'files': ['UNSW_NB15_training-set.csv'],
            'size': '~100MB',
            'attack_types': ['Fuzzers', 'Analysis', 'Backdoors', 'DoS', 'Exploits', 'Generic', 'Reconnaissance', 'Shellcode', 'Worms'],
        },
    }
    
    def add_arguments(self, parser):
        parser.add_argument(
            '--dataset',
            type=str,
            choices=list(self.DATASETS.keys()) + ['all'],
            help='Dataset to download'
        )
        parser.add_argument(
            '--list',
            action='store_true',
            help='List available datasets'
        )
        parser.add_argument(
            '--output-dir',
            type=str,
            default=None,
            help='Output directory for downloaded files'
        )
    
    def handle(self, *args, **options):
        if options['list']:
            self._list_datasets()
            return
        
        if not options['dataset']:
            self.stdout.write(self.style.ERROR('Specify --dataset or --list'))
            return
        
        # Set output directory
        output_dir = options['output_dir'] or os.path.join(
            settings.BASE_DIR, 'datasets'
        )
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        
        self._show_manual_instructions(output_dir)
    
    def _list_datasets(self):
        """List available datasets"""
        self.stdout.write('\nAvailable Datasets:')
        self.stdout.write('='*60)
        
        for key, dataset in self.DATASETS.items():
            self.stdout.write(f'\n{key}:')
            self.stdout.write(f'  Name:    {dataset["name"]}')
            self.stdout.write(f'  Type:    {dataset["type"]}')
            self.stdout.write(f'  Size:    {dataset["size"]}')
            self.stdout.write(f'  Attacks: {", ".join(dataset["attack_types"])}')
        
        self.stdout.write('\n')
    
    def _show_manual_instructions(self, output_dir: str):
        """Show manual download instructions"""
        self.stdout.write('\n' + '='*60)
        self.stdout.write('DATASET DOWNLOAD INSTRUCTIONS')
        self.stdout.write('='*60)
        
        self.stdout.write(f'\nDownload directory: {output_dir}')
        
        self.stdout.write('''
========================================
1. CIC-IDS-2017 (Recommended)
========================================

Download from: https://www.unb.ca/cic/datasets/ids-2017.html

Required files (CSV format - already extracted features):
  • Monday-WorkingHours.pcap_ISCX.csv  (Normal traffic)
  • Tuesday-WorkingHours.pcap_ISCX.csv (FTP-Patator, SSH-Patator)
  • Wednesday-WorkingHours.pcap_ISCX.csv (DoS, Heartbleed)
  • Thursday-WorkingHours.pcap_ISCX.csv (Web Attacks, Infiltration)
  • Friday-WorkingHours.pcap_ISCX.csv (Bot, PortScan, DDoS)

Place CSV files in:
  {output_dir}/cic2017/

Commands:
  mkdir -p {output_dir}/cic2017/
  # Download from the university website and place here


========================================
2. NSL-KDD (Easy to use)
========================================

Download from: https://www.unb.ca/cic/datasets/nsl.html
Or GitHub: https://github.com/defcom17/NSL_KDD

  wget -O {output_dir}/nsl_kdd/KDDTrain+.txt \\
    https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain+.txt
  
  wget -O {output_dir}/nsl_kdd/KDDTest+.txt \\
    https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest+.txt


========================================
3. UNSW-NB15
========================================

Download from: https://research.unsw.edu.au/projects/unsw-nb15-dataset

Place in:
  {output_dir}/unsw_nb15/


========================================
4. Using PCAP files directly
========================================

If you have PCAP files, process with Zeek first:

  # Process PCAP with Zeek
  zeek -C -r your_dataset.pcap LogAscii::use_json=T
  
  # Then use the generated conn.log
  python manage.py import_dataset \\
    --file /path/to/conn.log \\
    --format zeek \\
    --label attack


After downloading, run:
  python manage.py import_dataset --dataset cic2017 --dir {output_dir}/cic2017/
  python manage.py train_model --use-external-data
'''.format(output_dir=output_dir))