from rest_framework.permissions import BasePermission


class IsAdminOrReadOnly(BasePermission):
    """Allow read-only access to authenticated users, write access to admins"""
    
    def has_permission(self, request, view):
        if request.method in ['GET', 'HEAD', 'OPTIONS']:
            return request.user and request.user.is_authenticated
        return request.user and request.user.is_staff


class IsOwnerOrAdmin(BasePermission):
    """Allow access only to owner or admin"""
    
    def has_object_permission(self, request, view, obj):
        if request.user.is_staff:
            return True
        
        # Check if object has a user field
        if hasattr(obj, 'user'):
            return obj.user == request.user
        
        # Check if object has an owner field
        if hasattr(obj, 'owner'):
            return obj.owner == request.user
        
        return False


class HasAPIAccess(BasePermission):
    """Check if user has API access enabled"""
    
    def has_permission(self, request, view):
        if not request.user or not request.user.is_authenticated:
            return False
        
        # Check user profile for API access
        if hasattr(request.user, 'profile'):
            return request.user.profile.api_access_enabled
        
        return True


class CanUpload(BasePermission):
    """Check if user/API key can upload data"""
    
    def has_permission(self, request, view):
        if not request.user or not request.user.is_authenticated:
            return False
        
        # Admins can always upload
        if request.user.is_staff:
            return True
        
        # Check role
        if hasattr(request.user, 'profile'):
            return request.user.profile.role in ['ADMIN', 'ANALYST']
        
        return False


class CanExport(BasePermission):
    """Check if user can export data"""
    
    def has_permission(self, request, view):
        if not request.user or not request.user.is_authenticated:
            return False
        
        # Admins and researchers can export
        if request.user.is_staff:
            return True
        
        if hasattr(request.user, 'profile'):
            return request.user.profile.role in ['ADMIN', 'RESEARCHER']
        
        return False