"""Record changes to CloudGuard data and login events (US-08)."""

from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.db.models.signals import post_delete, post_save, pre_save
from django.dispatch import receiver

from .context import get_ip_address, get_user
from .models import AuditLog

# Fields that change on every save and add noise to the audit trail.
IGNORED_FIELDS = {"created_at", "updated_at"}


def tracked_models():
    from incidents.models import Incident, RemediationTask
    from resources.models import CloudResource

    return (CloudResource, Incident, RemediationTask)


def _value(instance, field):
    value = getattr(instance, field.attname)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


def _snapshot(instance):
    return {
        field.name: _value(instance, field)
        for field in instance._meta.concrete_fields
        if field.name not in IGNORED_FIELDS
    }


def record(action, *, user=None, instance=None, changes=None, object_type="", username=""):
    user = user or get_user()
    AuditLog.objects.create(
        actor=user,
        actor_username=username or (user.get_username() if user else ""),
        action=action,
        object_type=instance._meta.model_name if instance is not None else object_type,
        object_id=str(instance.pk) if instance is not None else "",
        object_repr=str(instance)[:255] if instance is not None else "",
        changes=changes or {},
        ip_address=get_ip_address(),
    )


@receiver(pre_save)
def remember_previous_values(sender, instance, **kwargs):
    if sender not in tracked_models() or instance.pk is None:
        return
    previous = sender.objects.filter(pk=instance.pk).first()
    instance._audit_previous = _snapshot(previous) if previous else None


@receiver(post_save)
def log_create_or_update(sender, instance, created, **kwargs):
    if sender not in tracked_models():
        return
    current = _snapshot(instance)
    if created:
        record(AuditLog.CREATE, instance=instance, changes={k: [None, v] for k, v in current.items()})
        return
    previous = getattr(instance, "_audit_previous", None) or {}
    changes = {k: [previous.get(k), v] for k, v in current.items() if previous.get(k) != v}
    if changes:
        record(AuditLog.UPDATE, instance=instance, changes=changes)


@receiver(post_delete)
def log_delete(sender, instance, **kwargs):
    if sender not in tracked_models():
        return
    record(AuditLog.DELETE, instance=instance, changes={k: [v, None] for k, v in _snapshot(instance).items()})


@receiver(user_logged_in)
def log_login(sender, request, user, **kwargs):
    record(AuditLog.LOGIN, user=user, object_type="user")


@receiver(user_logged_out)
def log_logout(sender, request, user, **kwargs):
    if user is not None:
        record(AuditLog.LOGOUT, user=user, object_type="user")


@receiver(user_login_failed)
def log_failed_login(sender, credentials, request=None, **kwargs):
    # Django removes the password from `credentials` before sending this signal.
    attempted = str(credentials.get("username", ""))[:150]
    record(AuditLog.LOGIN_FAILED, object_type="user", username=attempted, changes={"username": attempted})
