from datetime import timedelta

from django.db.models import Avg, Count, F
from django.utils import timezone
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.permissions import HasCloudGuardRole
from accounts.roles import ADMIN, get_role
from audit.models import AuditLog
from incidents.models import Incident, RemediationTask
from resources.models import CloudResource
from resources.risk import RISK_LEVELS

ACTIVE_INCIDENT_STATUSES = [Incident.OPEN, Incident.INVESTIGATING]


def count_by(queryset, field, choices):
    """Return {choice: count} including choices with zero items."""
    counts = dict(queryset.values_list(field).annotate(total=Count("id")).values_list(field, "total"))
    return {value: counts.get(value, 0) for value, _ in choices}


class DashboardView(APIView):
    """Security overview for Admins and Analysts (US-07)."""

    permission_classes = [IsAuthenticated, HasCloudGuardRole]

    def get(self, request):
        data = {
            "generated_at": timezone.now(),
            "resources": self.resource_summary(),
            "incidents": self.incident_summary(),
            "tasks": self.task_summary(request.user),
        }
        if get_role(request.user) == ADMIN:
            data["security_activity"] = self.security_activity()
        return Response(data)

    def resource_summary(self):
        resources = CloudResource.objects.all()
        riskiest = resources.filter(risk_score__gt=0).order_by("-risk_score", "name")[:5]
        return {
            "total": resources.count(),
            "by_risk_level": count_by(resources, "risk_level", RISK_LEVELS),
            "by_environment": count_by(resources, "environment", CloudResource.ENVIRONMENTS),
            "public": resources.filter(is_public=True).count(),
            "unencrypted": resources.filter(is_encrypted=False).count(),
            "top_riskiest": [
                {"id": r.id, "name": r.name, "risk_score": r.risk_score, "risk_level": r.risk_level}
                for r in riskiest
            ],
        }

    def incident_summary(self):
        incidents = Incident.objects.all()
        active = incidents.filter(status__in=ACTIVE_INCIDENT_STATUSES)
        resolved = incidents.filter(resolved_at__isnull=False)
        average = resolved.aggregate(avg=Avg(F("resolved_at") - F("created_at")))["avg"]
        return {
            "total": incidents.count(),
            "active": active.count(),
            "active_by_severity": count_by(active, "severity", Incident.SEVERITIES),
            "by_status": count_by(incidents, "status", Incident.STATUSES),
            "unresolved_critical": active.filter(severity="Critical").count(),
            "average_hours_to_resolve": round(average.total_seconds() / 3600, 1) if average else None,
            "average_minutes_to_resolve": round(average.total_seconds() / 60) if average else None,
        }

    def task_summary(self, user):
        tasks = RemediationTask.objects.all()
        unfinished = tasks.exclude(status=RemediationTask.DONE)
        return {
            "total": tasks.count(),
            "by_status": count_by(tasks, "status", RemediationTask.STATUSES),
            "overdue": unfinished.filter(due_date__lt=timezone.localdate()).count(),
            "my_open_tasks": unfinished.filter(assigned_to=user).count(),
        }

    def security_activity(self):
        since = timezone.now() - timedelta(hours=24)
        failed = AuditLog.objects.filter(action=AuditLog.LOGIN_FAILED, timestamp__gte=since)
        targeted = (
            failed.values("actor_username")
            .annotate(attempts=Count("id"))
            .order_by("-attempts", "actor_username")[:5]
        )
        return {
            "failed_logins_last_24h": failed.count(),
            "most_targeted_usernames": [
                {"username": row["actor_username"], "attempts": row["attempts"]} for row in targeted
            ],
            "changes_last_24h": AuditLog.objects.filter(
                action__in=[AuditLog.CREATE, AuditLog.UPDATE, AuditLog.DELETE], timestamp__gte=since
            ).count(),
        }
