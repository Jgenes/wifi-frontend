import time
import logging
from django.utils.deprecation import MiddlewareMixin
from apps.core.models import AuditLog
from apps.core.utils import get_client_ip

logger = logging.getLogger(__name__)


class AuditLogMiddleware(MiddlewareMixin):
    """
    Middleware to log API requests for audit purposes
    Implements FR-18 and NFR-04: Auditability
    """
    
    # Paths to exclude from logging
    EXCLUDE_PATHS = [
        '/api/docs/',
        '/api/schema/',
        '/api/redoc/',
        '/static/',
        '/media/',
        '/favicon.ico',
        '/health/',
    ]
    
    # Methods that modify data
    AUDIT_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE']
    
    def process_request(self, request):
        """Record request start time"""
        request._audit_start_time = time.time()
    
    def process_response(self, request, response):
        """Log the request/response"""
        # Skip excluded paths
        path = request.path
        if any(path.startswith(excluded) for excluded in self.EXCLUDE_PATHS):
            return response
        
        # Only audit specific methods or authentication endpoints
        method = request.method
        is_auth_endpoint = '/auth/' in path
        
        if method not in self.AUDIT_METHODS and not is_auth_endpoint:
            return response
        
        try:
            # Calculate duration
            duration_ms = None
            if hasattr(request, '_audit_start_time'):
                duration_ms = (time.time() - request._audit_start_time) * 1000
            
            # Determine action type
            action_type = self._get_action_type(path, method)
            
            # Get user
            user = request.user if request.user.is_authenticated else None
            
            # Create audit log
            AuditLog.objects.create(
                user=user,
                action_type=action_type,
                description=f"{method} {path}",
                ip_address=get_client_ip(request),
                user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
                request_method=method,
                request_path=path,
                status_code=response.status_code,
                duration_ms=duration_ms,
            )
        except Exception as e:
            # Don't let audit logging break the request
            logger.error(f"Audit logging failed: {e}")
        
        return response
    
    def _get_action_type(self, path, method):
        """Determine action type based on path and method"""
        if '/auth/token/' in path:
            return AuditLog.ActionTypes.USER_LOGIN
        elif '/upload/' in path:
            return AuditLog.ActionTypes.DATA_UPLOAD
        elif '/alerts/' in path:
            return AuditLog.ActionTypes.ALERT_REVIEWED
        else:
            return AuditLog.ActionTypes.USER_ACTION