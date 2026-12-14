from django.core.management.base import BaseCommand
from django.contrib.auth.models import User
from apps.accounts.models import UserProfile
import secrets
import string


class Command(BaseCommand):
    help = 'Create a sensor user for authentication'

    def add_arguments(self, parser):
        parser.add_argument(
            'name',
            type=str,
            help='Sensor name (will be used as username)'
        )
        parser.add_argument(
            '--password',
            type=str,
            help='Password (auto-generated if not provided)'
        )

    def handle(self, *args, **options):
        name = options['name'].lower().replace(' ', '_')
        username = f"sensor_{name}"
        
        # Check if user exists
        if User.objects.filter(username=username).exists():
            self.stdout.write(self.style.ERROR(f'User {username} already exists'))
            return
        
        # Generate password if not provided
        password = options['password']
        if not password:
            alphabet = string.ascii_letters + string.digits
            password = ''.join(secrets.choice(alphabet) for _ in range(24))
        
        # Create user
        user = User.objects.create_user(
            username=username,
            password=password,
            email=f'{username}@sensor.local',
            is_active=True
        )
        
        # Create profile with sensor role
        UserProfile.objects.create(
            user=user,
            role='ANALYST',  # Sensors can upload
            api_access_enabled=True
        )
        
        self.stdout.write(self.style.SUCCESS(f'\nSensor user created successfully!\n'))
        self.stdout.write(f'Username: {username}')
        self.stdout.write(f'Password: {password}')
        self.stdout.write('')
        self.stdout.write('Add to your sensor config.env:')
        self.stdout.write(f'  THREAT_DETECTION_USERNAME="{username}"')
        self.stdout.write(f'  THREAT_DETECTION_PASSWORD="{password}"')
        self.stdout.write('')
        self.stdout.write(self.style.WARNING('⚠️  Save these credentials - password cannot be retrieved later!'))