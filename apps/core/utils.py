import hashlib
import secrets
import logging
from typing import Any, Dict, Optional
from django.conf import settings
from rest_framework.views import exception_handler
from rest_framework.response import Response
from rest_framework import status

logger = logging.getLogger(__name__)


def hash_identifier(identifier: str, salt: str = None) -> str:
    """
    Hash sensitive identifiers for privacy protection
    Implements NFR-01: Privacy and ethics - anonymize identifiers
    """
    if not identifier:
        return ''
    
    salt = salt or getattr(settings, 'ANONYMIZATION_SALT', '')
    combined = f"{identifier}{salt}"
    return hashlib.sha256(combined.encode()).hexdigest()[:32]


def generate_api_key() -> str:
    """Generate a secure API key"""
    return secrets.token_urlsafe(32)


def generate_unique_id(prefix: str = '') -> str:
    """Generate a unique identifier with optional prefix"""
    import uuid
    unique_part = uuid.uuid4().hex[:16]
    return f"{prefix}_{unique_part}" if prefix else unique_part


def custom_exception_handler(exc, context):
    """Custom exception handler for DRF"""
    response = exception_handler(exc, context)
    
    if response is not None:
        # Add custom error format
        custom_response = {
            'success': False,
            'error': {
                'code': response.status_code,
                'message': get_error_message(response),
                'details': response.data if isinstance(response.data, dict) else {'detail': response.data}
            }
        }
        response.data = custom_response
    else:
        # Handle unhandled exceptions
        logger.exception(f"Unhandled exception: {exc}")
        response = Response(
            {
                'success': False,
                'error': {
                    'code': 500,
                    'message': 'Internal server error',
                    'details': {}
                }
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )
    
    return response


def get_error_message(response) -> str:
    """Extract error message from response"""
    if hasattr(response, 'data'):
        if isinstance(response.data, dict):
            if 'detail' in response.data:
                return str(response.data['detail'])
            if 'message' in response.data:
                return str(response.data['message'])
        elif isinstance(response.data, list) and response.data:
            return str(response.data[0])
    
    status_messages = {
        400: 'Bad Request',
        401: 'Unauthorized',
        403: 'Forbidden',
        404: 'Not Found',
        405: 'Method Not Allowed',
        429: 'Too Many Requests',
        500: 'Internal Server Error',
    }
    return status_messages.get(response.status_code, 'Error')


def get_client_ip(request) -> Optional[str]:
    """Extract client IP from request"""
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        return x_forwarded_for.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR')


def format_file_size(size_bytes: int) -> str:
    """Format file size in human readable format"""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size_bytes < 1024.0:
            return f"{size_bytes:.2f} {unit}"
        size_bytes /= 1024.0
    return f"{size_bytes:.2f} PB"


def safe_json_loads(json_string: str, default: Any = None) -> Any:
    """Safely load JSON string"""
    import json
    try:
        return json.loads(json_string)
    except (json.JSONDecodeError, TypeError):
        return default


class Singleton(type):
    """Singleton metaclass"""
    _instances = {}
    
    def __call__(cls, *args, **kwargs):
        if cls not in cls._instances:
            cls._instances[cls] = super().__call__(*args, **kwargs)
        return cls._instances[cls]