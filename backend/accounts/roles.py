"""CloudGuard user roles.

Roles are stored as Django groups so they can be managed in the admin site.

- Admin:   full access (view, create, edit, delete).
- Analyst: read-only access (view only).

Users with no role get no access (principle of least privilege).
Django superusers are always treated as Admins.
"""

ADMIN = "Admin"
ANALYST = "Analyst"
ALL_ROLES = (ADMIN, ANALYST)


def get_role(user):
    """Return the user's CloudGuard role name, or None if they have none."""
    if not user or not user.is_authenticated:
        return None
    if user.is_superuser:
        return ADMIN
    group_names = set(user.groups.values_list("name", flat=True))
    if ADMIN in group_names:
        return ADMIN
    if ANALYST in group_names:
        return ANALYST
    return None
