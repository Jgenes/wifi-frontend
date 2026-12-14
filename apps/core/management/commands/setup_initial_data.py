from django.core.management.base import BaseCommand
from django.contrib.auth.models import User
from apps.core.models import SystemConfiguration
from apps.collector.models import DataSource
from apps.detection.models import MLModel
import secrets


class Command(BaseCommand):
    help = 'Setup initial data for the WiFi Threat Detection system'
    
    def add_arguments(self, parser):
        parser.add_argument(
            '--create-superuser',
            action='store_true',
            help='Create a superuser account',
        )
        parser.add_argument(
            '--username',
            type=str,
            default='admin',
            help='Superuser username (default: admin)',
        )
        parser.add_argument(
            '--email',
            type=str,
            default='admin@localhost',
            help='Superuser email',
        )
        parser.add_argument(
            '--password',
            type=str,
            default='admin123',
            help='Superuser password (default: admin123)',
        )
    
    def handle(self, *args, **options):
        self.stdout.write('Setting up initial data...\n')
        
        # Create superuser if requested
        if options['create_superuser']:
            self._create_superuser(
                options['username'],
                options['email'],
                options['password']
            )
        
        # Create system configurations
        self._create_system_configurations()
        
        # Create default data source
        self._create_default_data_source()
        
        # Create placeholder ML model
        self._create_placeholder_model()
        
        self.stdout.write(self.style.SUCCESS('\nInitial data setup complete!'))
    
    def _create_superuser(self, username, email, password):
        if User.objects.filter(username=username).exists():
            self.stdout.write(f'  Superuser "{username}" already exists')
        else:
            User.objects.create_superuser(
                username=username,
                email=email,
                password=password
            )
            self.stdout.write(self.style.SUCCESS(f'  Created superuser: {username}'))
    
    def _create_system_configurations(self):
        configs = [
            {
                'key': 'anomaly_threshold',
                'value': 0.7,
                'value_type': 'float',
                'description': 'Threshold for anomaly detection alerts',
            },
            {
                'key': 'risk_thresholds',
                'value': {'LOW': 0.3, 'MEDIUM': 0.6, 'HIGH': 0.8, 'CRITICAL': 0.95},
                'value_type': 'json',
                'description': 'Risk score thresholds for severity classification',
            },
            {
                'key': 'data_retention_days',
                'value': 90,
                'value_type': 'integer',
                'description': 'Number of days to retain data',
            },
            {
                'key': 'max_upload_size_mb',
                'value': 100,
                'value_type': 'integer',
                'description': 'Maximum file upload size in MB',
            },
            {
                'key': 'alert_email_notifications',
                'value': False,
                'value_type': 'boolean',
                'description': 'Enable email notifications for critical alerts',
            },
        ]
        
        for config in configs:
            obj, created = SystemConfiguration.objects.get_or_create(
                key=config['key'],
                defaults=config
            )
            status = 'created' if created else 'exists'
            self.stdout.write(f'  Config "{config["key"]}": {status}')
    
    def _create_default_data_source(self):
        api_key = secrets.token_urlsafe(32)
        
        source, created = DataSource.objects.get_or_create(
            name='Default Sensor',
            defaults={
                'source_type': 'ZEEK',
                'description': 'Default data source for manual uploads and API ingestion',
                'api_key': api_key,
                'is_active': True,
            }
        )
        
        if created:
            self.stdout.write(self.style.SUCCESS(f'  Created default data source'))
            self.stdout.write(f'    API Key: {api_key}')
            self.stdout.write(self.style.WARNING('    Save this API key - it cannot be retrieved later!'))
        else:
            self.stdout.write(f'  Default data source already exists')
    
    def _create_placeholder_model(self):
        model, created = MLModel.objects.get_or_create(
            name='Isolation Forest Detector',
            version='v1.0.0',
            defaults={
                'model_type': 'ISOLATION_FOREST',
                'description': 'Default anomaly detection model using Isolation Forest',
                'status': 'ACTIVE',
                'is_default': True,
                'hyperparameters': {
                    'n_estimators': 100,
                    'contamination': 0.1,
                    'max_samples': 'auto',
                },
            }
        )
        
        status = 'created' if created else 'exists'
        self.stdout.write(f'  ML Model placeholder: {status}')