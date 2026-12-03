from rest_framework import filters, viewsets
from rest_framework.exceptions import ValidationError
from rest_framework.permissions import IsAuthenticated

from accounts.permissions import IncidentPermission

from .models import Incident
from .serializers import IncidentSerializer


class IncidentViewSet(viewsets.ModelViewSet):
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
