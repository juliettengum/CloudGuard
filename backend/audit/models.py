from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.db import models


class AuditLogQuerySet(models.QuerySet):
    """Block bulk changes so audit entries cannot be altered or removed."""

    def update(self, **kwargs):
        raise PermissionDenied("Audit log entries cannot be changed.")

    def delete(self):
        raise PermissionDenied("Audit log entries cannot be deleted.")


class AuditLog(models.Model):
    """A permanent, read-only record of an action in CloudGuard (US-08)."""

    CREATE = "create"
    UPDATE = "update"
    DELETE = "delete"
    LOGIN = "login"
    LOGIN_FAILED = "login_failed"
    LOGOUT = "logout"
    ACTIONS = [
        (CREATE, "Create"),
        (UPDATE, "Update"),
        (DELETE, "Delete"),
        (LOGIN, "Login"),
        (LOGIN_FAILED, "Failed login"),
        (LOGOUT, "Logout"),
    ]

    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="audit_entries",
    )
    # Stored separately so the record survives if the user is later deleted.
    actor_username = models.CharField(max_length=150, blank=True)
    action = models.CharField(max_length=20, choices=ACTIONS, db_index=True)
    object_type = models.CharField(max_length=50, blank=True, db_index=True)
    object_id = models.CharField(max_length=50, blank=True)
    object_repr = models.CharField(max_length=255, blank=True)
    changes = models.JSONField(default=dict, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)

    objects = AuditLogQuerySet.as_manager()

    class Meta:
        ordering = ["-timestamp", "-id"]

    def save(self, *args, **kwargs):
        if self.pk is not None:
            raise PermissionDenied("Audit log entries cannot be changed.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise PermissionDenied("Audit log entries cannot be deleted.")

    def __str__(self):
        who = self.actor_username or "anonymous"
        return f"{self.timestamp:%Y-%m-%d %H:%M} {who} {self.action} {self.object_type} {self.object_repr}"
