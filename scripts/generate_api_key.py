#!/usr/bin/env python3
"""
Quick script to generate API key for a user
Run from project root: python scripts/generate_api_key.py
"""

import os
import sys
import django
import secrets

# Setup Django
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings.development')
django.setup()

from django.contrib.auth.models import User
from apps.accounts.models import APIKey


def create_api_key(username: str, key_name: str = "Default Key"):
    """Create an API key for a user"""
    try:
        user = User.objects.get(username=username)
    except User.DoesNotExist:
        print(f"Error: User '{username}' not found")
        print("\nAvailable users:")
        for u in User.objects.all():
            print(f"  - {u.username}")
        return None
    
    api_key = secrets.token_urlsafe(32)
    
    key_obj = APIKey.objects.create(
        user=user,
        name=key_name,
        key=api_key,
        can_upload=True,
        can_read=True,
        can_export=False,
        is_active=True
    )
    
    return api_key


def create_sensor(name: str, source_type: str = "ZEEK"):
    """Create a data source/sensor"""
    from apps.collector.models import DataSource
    
    api_key = secrets.token_urlsafe(32)
    
    source = DataSource.objects.create(
        name=name,
        source_type=source_type,
        api_key=api_key,
        is_active=True
    )
    
    return api_key, source


def main():
    print("\n" + "="*50)
    print("WiFi Threat Detection - API Key Generator")
    print("="*50 + "\n")
    
    print("Options:")
    print("1. Create User API Key")
    print("2. Create Sensor API Key")
    print("3. List existing keys")
    print("4. Exit")
    
    choice = input("\nSelect option (1-4): ").strip()
    
    if choice == "1":
        username = input("Enter username: ").strip()
        key_name = input("Enter key name (default: 'Default Key'): ").strip() or "Default Key"
        
        api_key = create_api_key(username, key_name)
        if api_key:
            print("\n" + "="*50)
            print("✓ API Key created successfully!")
            print("="*50)
            print(f"\nAPI Key: {api_key}")
            print("\n⚠️  Save this key - it cannot be retrieved later!")
            print("="*50 + "\n")
    
    elif choice == "2":
        name = input("Enter sensor name: ").strip()
        
        api_key, source = create_sensor(name)
        print("\n" + "="*50)
        print("✓ Sensor created successfully!")
        print("="*50)
        print(f"\nSensor ID: {source.id}")
        print(f"Sensor Name: {source.name}")
        print(f"\nAPI Key: {api_key}")
        print("\n⚠️  Save this key - it cannot be retrieved later!")
        print("\nAdd to your sensor config.env:")
        print(f'  API_KEY="{api_key}"')
        print("="*50 + "\n")
    
    elif choice == "3":
        print("\n--- User API Keys ---")
        for key in APIKey.objects.all():
            status = "Active" if key.is_active else "Inactive"
            print(f"  {key.name} ({key.user.username}) - {status} - {key.key[:8]}...")
        
        print("\n--- Sensor API Keys ---")
        from apps.collector.models import DataSource
        for source in DataSource.objects.all():
            status = "Active" if source.is_active else "Inactive"
            print(f"  {source.name} ({source.source_type}) - {status} - {source.api_key[:8]}...")
        print()
    
    elif choice == "4":
        print("Bye!")
        sys.exit(0)
    
    else:
        print("Invalid option")


if __name__ == "__main__":
    main()