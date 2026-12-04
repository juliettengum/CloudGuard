from django.utils import timezone
from rest_framework import filters, viewsets
from rest_framework.exceptions import ValidationError
from rest_framework.permissions import IsAuthenticated

from accounts.permissions import IncidentPermission, RemediationTaskPermission
from audit.mixins import AuditUserMixin

from .models import Incident, RemediationTask
from .serializers import IncidentSerializer, RemediationTaskSerializer


class IncidentViewSet(AuditUserMixin, viewsets.ModelViewSet):
    """Report and track security incidents (US-05)."""

    queryset = Incident.objects.select_related("resource", "reported_by")
    serializer_class = IncidentSerializer
    permission_classes = [IsAuthenticated, IncidentPermission]
    filter_backends = [filters.OrderingFilter]
    ordering_fields = ["created_at", "updated_at", "resolved_at"]

    FILTERS = {
        "status": {value for value, _ in Incident.STATUSES},
        "severity": {value for value, _ in Incident.SEVERITIES},
    }

    def get_queryset(self):
        """Filter with ?status=open, ?severity=High,Critical or ?resource=3."""
        queryset = super().get_queryset()
        params = self.request.query_params

        for field, valid in self.FILTERS.items():
            raw = params.get(field)
            if not raw:
                continue
            requested = [v.strip() for v in raw.split(",")]
            if field == "severity":
                requested = [v.capitalize() for v in requested]
            else:
                requested = [v.lower() for v in requested]
            invalid = [v for v in requested if v not in valid]
            if invalid:
                raise ValidationError(
                    {field: f"Invalid value(s): {', '.join(invalid)}. Use one of: {', '.join(sorted(valid))}."}
                )
            queryset = queryset.filter(**{f"{field}__in": requested})

        resource = params.get("resource")
        if resource:
            if not resource.isdigit():
                raise ValidationError({"resource": "Must be a resource ID number."})
            queryset = queryset.filter(resource_id=int(resource))
        return queryset

    def perform_create(self, serializer):
        serializer.save(reported_by=self.request.user)


class RemediationTaskViewSet(AuditUserMixin, viewsets.ModelViewSet):
    """Assign and track work to fix incidents (US-06)."""

    queryset = RemediationTask.objects.select_related("incident", "assigned_to", "created_by")
    serializer_class = RemediationTaskSerializer
    permission_classes = [IsAuthenticated, RemediationTaskPermission]
    filter_backends = [filters.OrderingFilter]
    ordering_fields = ["due_date", "created_at", "updated_at"]

    def get_queryset(self):
        """Filter with ?assigned_to=me, ?status=todo, ?incident=4 or ?overdue=true."""
        queryset = super().get_queryset()
        params = self.request.query_params

        assigned_to = params.get("assigned_to")
        if assigned_to:
            if assigned_to == "me":
                queryset = queryset.filter(assigned_to=self.request.user)
            elif assigned_to.isdigit():
                queryset = queryset.filter(assigned_to_id=int(assigned_to))
            else:
                raise ValidationError({"assigned_to": "Use 'me' or a user ID number."})

        task_status = params.get("status")
        if task_status:
            valid = {value for value, _ in RemediationTask.STATUSES}
            requested = [v.strip().lower() for v in task_status.split(",")]
            invalid = [v for v in requested if v not in valid]
            if invalid:
                raise ValidationError(
                    {"status": f"Invalid value(s): {', '.join(invalid)}. Use one of: {', '.join(sorted(valid))}."}
                )
            queryset = queryset.filter(status__in=requested)

        incident = params.get("incident")
        if incident:
            if not incident.isdigit():
                raise ValidationError({"incident": "Must be an incident ID number."})
            queryset = queryset.filter(incident_id=int(incident))

        overdue = params.get("overdue")
        if overdue is not None:
            if overdue.lower() not in ("true", "false"):
                raise ValidationError({"overdue": "Use 'true' or 'false'."})
            overdue_q = queryset.exclude(status=RemediationTask.DONE).filter(due_date__lt=timezone.localdate())
            queryset = overdue_q if overdue.lower() == "true" else queryset.exclude(id__in=overdue_q.values("id"))
        return queryset

    def perform_create(self, serializer):
        serializer.save(created_by=self.request.user)
