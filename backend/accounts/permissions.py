from rest_framework.permissions import SAFE_METHODS, BasePermission

from .roles import ADMIN, ANALYST, get_role


class RoleBasedPermission(BasePermission):
    """Analysts can read; only Admins can create, update or delete."""

    message = "You do not have a CloudGuard role that allows this action."

    def has_permission(self, request, view):
        role = get_role(request.user)
        if role == ADMIN:
            return True
        if role == ANALYST:
            return request.method in SAFE_METHODS
        return False


class IncidentPermission(BasePermission):
    """Admins and Analysts can report and update incidents; only Admins can delete."""

    message = "You do not have a CloudGuard role that allows this action."

    def has_permission(self, request, view):
        role = get_role(request.user)
        if role == ADMIN:
            return True
        if role == ANALYST:
            return request.method != "DELETE"
        return False
