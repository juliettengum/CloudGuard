from rest_framework import viewsets
from rest_framework.exceptions import ValidationError
from rest_framework.permissions import IsAuthenticated

from accounts.permissions import IsCloudGuardAdmin

from .models import AuditLog
from .serializers import AuditLogSerializer


class AuditLogViewSet(viewsets.ReadOnlyModelViewSet):
    """Read-only audit trail, visible to Admins only (US-08)."""

    queryset = AuditLog.objects.all()
    serializer_class = AuditLogSerializer
    permission_classes = [IsAuthenticated, IsCloudGuardAdmin]

    def get_queryset(self):
        """Filter with ?action=update, ?object_type=incident, ?object_id=3 or ?actor=jane."""
        queryset = super().get_queryset()
        params = self.request.query_params

        action = params.get("action")
        if action:
            valid = {value for value, _ in AuditLog.ACTIONS}
            requested = [v.strip().lower() for v in action.split(",")]
            invalid = [v for v in requested if v not in valid]
            if invalid:
                raise ValidationError(
                    {"action": f"Invalid value(s): {', '.join(invalid)}. Use one of: {', '.join(sorted(valid))}."}
                )
            queryset = queryset.filter(action__in=requested)

        for param, field in (("object_type", "object_type"), ("object_id", "object_id"), ("actor", "actor_username")):
            value = params.get(param)
            if value:
                queryset = queryset.filter(**{field: value.strip()})
        return queryset
