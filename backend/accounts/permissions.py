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


class RemediationTaskPermission(BasePermission):
    """Admins manage tasks. Analysts can view all tasks and update their own."""

    message = "You do not have a CloudGuard role that allows this action."

    def has_permission(self, request, view):
        role = get_role(request.user)
        if role == ADMIN:
            return True
        if role == ANALYST:
            return request.method in SAFE_METHODS or request.method in ("PUT", "PATCH")
        return False

    def has_object_permission(self, request, view, obj):
        if get_role(request.user) == ADMIN or request.method in SAFE_METHODS:
            return True
        # Analysts may only update tasks assigned to them.
        return obj.assigned_to_id == request.user.id


class IsCloudGuardAdmin(BasePermission):
    """Only Admins (and superusers)."""

    message = "Only CloudGuard Admins can access this."

    def has_permission(self, request, view):
        return get_role(request.user) == ADMIN


class HasCloudGuardRole(BasePermission):
    """Any user with a CloudGuard role (Admin or Analyst)."""

    message = "You do not have a CloudGuard role that allows this action."

    def has_permission(self, request, view):
        return get_role(request.user) is not None
