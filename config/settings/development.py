"""
Development settings for WiFi Threat Detection project.
"""
from .base import *

DEBUG = True

ALLOWED_HOSTS = ['*']

# Use SQLite for simpler development setup (optional)
DATABASES = {
       'default': {
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': 'Wifi',
        'USER': 'postgres',
        'PASSWORD': 'Wifi',
        'HOST': 'localhost',
        'PORT': '5432',
    }
 }

# Email backend for development
EMAIL_BACKEND = 'django.core.mail.backends.console.EmailBackend'

# Disable password validators in development
AUTH_PASSWORD_VALIDATORS = []

# CORS - Allow all in development
CORS_ALLOW_ALL_ORIGINS = True

# Cache - Use local memory so development does not require a Redis server
CACHES = {
    'default': {
        'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        'LOCATION': 'wifi-threat-development',
    }
}

# Debug toolbar (optional)
# INSTALLED_APPS += ['debug_toolbar']
# MIDDLEWARE.insert(0, 'debug_toolbar.middleware.DebugToolbarMiddleware')
# INTERNAL_IPS = ['127.0.0.1']

# More verbose logging in development
LOGGING['handlers']['console']['level'] = 'DEBUG'
LOGGING['loggers']['apps']['level'] = 'DEBUG'

# Celery - Run tasks synchronously in development
# CELERY_TASK_ALWAYS_EAGER = True
# CELERY_TASK_EAGER_PROPAGATES = True