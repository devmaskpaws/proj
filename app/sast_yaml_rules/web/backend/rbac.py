"""
Role-based access control (RBAC) module for SAST Scanner.
Defines permissions for different user roles.
"""

from typing import Dict, List, Set
from enum import Enum


class Role(Enum):
    """User roles in the system."""
    ADMIN = "admin"
    DEVELOPER = "developer"
    VIEWER = "viewer"


class Permission(Enum):
    """System permissions."""
    # Scan permissions
    CREATE_SCAN = "create_scan"
    VIEW_SCAN = "view_scan"
    DELETE_SCAN = "delete_scan"
    EXPORT_SCAN = "export_scan"
    
    # User management permissions
    VIEW_USERS = "view_users"
    CREATE_USER = "create_user"
    UPDATE_USER_ROLE = "update_user_role"
    TOGGLE_USER_STATUS = "toggle_user_status"
    DELETE_USER = "delete_user"
    
    # Rule management permissions
    VIEW_RULES = "view_rules"
    CREATE_RULE = "create_rule"
    UPDATE_RULE = "update_rule"
    DELETE_RULE = "delete_rule"
    
    # System permissions
    VIEW_DASHBOARD = "view_dashboard"
    VIEW_STATISTICS = "view_statistics"
    MANAGE_PERFORMANCE = "manage_performance"
    MANAGE_CACHE = "manage_cache"
    
    # Dependency scanning
    VIEW_DEPENDENCIES = "view_dependencies"
    SCAN_DEPENDENCIES = "scan_dependencies"


# Role-based permissions mapping
ROLE_PERMISSIONS: Dict[Role, Set[Permission]] = {
    Role.ADMIN: {
        # Admin has all permissions
        Permission.CREATE_SCAN,
        Permission.VIEW_SCAN,
        Permission.DELETE_SCAN,
        Permission.EXPORT_SCAN,
        Permission.VIEW_USERS,
        Permission.CREATE_USER,
        Permission.UPDATE_USER_ROLE,
        Permission.TOGGLE_USER_STATUS,
        Permission.DELETE_USER,
        Permission.VIEW_RULES,
        Permission.CREATE_RULE,
        Permission.UPDATE_RULE,
        Permission.DELETE_RULE,
        Permission.VIEW_DASHBOARD,
        Permission.VIEW_STATISTICS,
        Permission.MANAGE_PERFORMANCE,
        Permission.MANAGE_CACHE,
        Permission.VIEW_DEPENDENCIES,
        Permission.SCAN_DEPENDENCIES,
    },
    
    Role.DEVELOPER: {
        # Developer can create scans, view results, manage rules
        Permission.CREATE_SCAN,
        Permission.VIEW_SCAN,
        Permission.EXPORT_SCAN,
        Permission.VIEW_RULES,
        Permission.CREATE_RULE,
        Permission.UPDATE_RULE,
        Permission.DELETE_RULE,
        Permission.VIEW_DASHBOARD,
        Permission.VIEW_STATISTICS,
        Permission.VIEW_DEPENDENCIES,
        Permission.SCAN_DEPENDENCIES,
    },
    
    Role.VIEWER: {
        # Viewer can only view scans and dashboard
        Permission.VIEW_SCAN,
        Permission.EXPORT_SCAN,
        Permission.VIEW_DASHBOARD,
        Permission.VIEW_STATISTICS,
        Permission.VIEW_DEPENDENCIES,
    }
}


class RBAC:
    """Role-Based Access Control manager."""
    
    @staticmethod
    def has_permission(user_role: str, permission: Permission) -> bool:
        """Check if user role has specific permission."""
        try:
            role = Role(user_role)
            return permission in ROLE_PERMISSIONS.get(role, set())
        except ValueError:
            return False
    
    @staticmethod
    def get_permissions(user_role: str) -> Set[Permission]:
        """Get all permissions for a user role."""
        try:
            role = Role(user_role)
            return ROLE_PERMISSIONS.get(role, set())
        except ValueError:
            return set()
    
    @staticmethod
    def can_create_scan(user_role: str) -> bool:
        """Check if user can create scans."""
        return RBAC.has_permission(user_role, Permission.CREATE_SCAN)
    
    @staticmethod
    def can_view_scan(user_role: str) -> bool:
        """Check if user can view scans."""
        return RBAC.has_permission(user_role, Permission.VIEW_SCAN)
    
    @staticmethod
    def can_delete_scan(user_role: str) -> bool:
        """Check if user can delete scans."""
        return RBAC.has_permission(user_role, Permission.DELETE_SCAN)
    
    @staticmethod
    def can_export_scan(user_role: str) -> bool:
        """Check if user can export scan results."""
        return RBAC.has_permission(user_role, Permission.EXPORT_SCAN)
    
    @staticmethod
    def can_view_users(user_role: str) -> bool:
        """Check if user can view user list."""
        return RBAC.has_permission(user_role, Permission.VIEW_USERS)
    
    @staticmethod
    def can_create_user(user_role: str) -> bool:
        """Check if user can create new users."""
        return RBAC.has_permission(user_role, Permission.CREATE_USER)
    
    @staticmethod
    def can_update_user_role(user_role: str) -> bool:
        """Check if user can update user roles."""
        return RBAC.has_permission(user_role, Permission.UPDATE_USER_ROLE)
    
    @staticmethod
    def can_toggle_user_status(user_role: str) -> bool:
        """Check if user can toggle user active status."""
        return RBAC.has_permission(user_role, Permission.TOGGLE_USER_STATUS)
    
    @staticmethod
    def can_delete_user(user_role: str) -> bool:
        """Check if user can delete users."""
        return RBAC.has_permission(user_role, Permission.DELETE_USER)
    
    @staticmethod
    def can_view_rules(user_role: str) -> bool:
        """Check if user can view custom rules."""
        return RBAC.has_permission(user_role, Permission.VIEW_RULES)
    
    @staticmethod
    def can_create_rule(user_role: str) -> bool:
        """Check if user can create custom rules."""
        return RBAC.has_permission(user_role, Permission.CREATE_RULE)
    
    @staticmethod
    def can_update_rule(user_role: str) -> bool:
        """Check if user can update custom rules."""
        return RBAC.has_permission(user_role, Permission.UPDATE_RULE)
    
    @staticmethod
    def can_delete_rule(user_role: str) -> bool:
        """Check if user can delete custom rules."""
        return RBAC.has_permission(user_role, Permission.DELETE_RULE)
    
    @staticmethod
    def can_view_dashboard(user_role: str) -> bool:
        """Check if user can view dashboard."""
        return RBAC.has_permission(user_role, Permission.VIEW_DASHBOARD)
    
    @staticmethod
    def can_view_statistics(user_role: str) -> bool:
        """Check if user can view statistics."""
        return RBAC.has_permission(user_role, Permission.VIEW_STATISTICS)
    
    @staticmethod
    def can_manage_performance(user_role: str) -> bool:
        """Check if user can manage performance settings."""
        return RBAC.has_permission(user_role, Permission.MANAGE_PERFORMANCE)
    
    @staticmethod
    def can_manage_cache(user_role: str) -> bool:
        """Check if user can manage cache."""
        return RBAC.has_permission(user_role, Permission.MANAGE_CACHE)
    
    @staticmethod
    def can_view_dependencies(user_role: str) -> bool:
        """Check if user can view dependency scans."""
        return RBAC.has_permission(user_role, Permission.VIEW_DEPENDENCIES)
    
    @staticmethod
    def can_scan_dependencies(user_role: str) -> bool:
        """Check if user can scan dependencies."""
        return RBAC.has_permission(user_role, Permission.SCAN_DEPENDENCIES)
    
    @staticmethod
    def is_admin(user_role: str) -> bool:
        """Check if user is admin."""
        return user_role == Role.ADMIN.value
    
    @staticmethod
    def is_developer(user_role: str) -> bool:
        """Check if user is developer."""
        return user_role == Role.DEVELOPER.value
    
    @staticmethod
    def is_viewer(user_role: str) -> bool:
        """Check if user is viewer."""
        return user_role == Role.VIEWER.value
    
    @staticmethod
    def get_role_display_name(role: str) -> str:
        """Get display name for role."""
        role_names = {
            Role.ADMIN.value: "Administrator",
            Role.DEVELOPER.value: "Developer",
            Role.VIEWER.value: "Viewer"
        }
        return role_names.get(role, "Unknown")
    
    @staticmethod
    def get_role_description(role: str) -> str:
        """Get description for role."""
        descriptions = {
            Role.ADMIN.value: "Full system access including user management and system configuration",
            Role.DEVELOPER.value: "Can create scans, view results, and manage custom rules",
            Role.VIEWER.value: "Can only view scan results and dashboard statistics"
        }
        return descriptions.get(role, "Unknown role")
    
    @staticmethod
    def get_all_roles() -> List[Dict[str, str]]:
        """Get all available roles with their information."""
        return [
            {
                "value": Role.ADMIN.value,
                "name": RBAC.get_role_display_name(Role.ADMIN.value),
                "description": RBAC.get_role_description(Role.ADMIN.value),
                "permissions": list(ROLE_PERMISSIONS[Role.ADMIN])
            },
            {
                "value": Role.DEVELOPER.value,
                "name": RBAC.get_role_display_name(Role.DEVELOPER.value),
                "description": RBAC.get_role_description(Role.DEVELOPER.value),
                "permissions": list(ROLE_PERMISSIONS[Role.DEVELOPER])
            },
            {
                "value": Role.VIEWER.value,
                "name": RBAC.get_role_display_name(Role.VIEWER.value),
                "description": RBAC.get_role_description(Role.VIEWER.value),
                "permissions": list(ROLE_PERMISSIONS[Role.VIEWER])
            }
        ]
