

# Create your views here.

from django.db.models import ProtectedError
from rest_framework import filters, status, viewsets
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated

from accounts.permissions import RoleBasedPermission
from audit.mixins import AuditUserMixin

from .models import CloudResource
from .risk import RISK_LEVELS
from .serializers import CloudResourceSerializer


class CloudResourceViewSet(AuditUserMixin, viewsets.ModelViewSet):
    queryset = CloudResource.objects.all().order_by("-created_at")
    serializer_class = CloudResourceSerializer
    permission_classes = [IsAuthenticated, RoleBasedPermission]

    # Sorting: ?ordering=-risk_score (highest risk first), ?ordering=name, etc.
    filter_backends = [filters.OrderingFilter]
    ordering_fields = ["risk_score", "name", "created_at", "updated_at"]

    def get_queryset(self):
        """Filter by risk level: ?risk_level=Critical or ?risk_level=High,Critical"""
        queryset = super().get_queryset()
        risk_level = self.request.query_params.get("risk_level")
        if risk_level:
            requested = [level.strip().capitalize() for level in risk_level.split(",")]
            valid = {value for value, _ in RISK_LEVELS}
            invalid = [level for level in requested if level not in valid]
            if invalid:
                raise ValidationError(
                    {"risk_level": f"Invalid value(s): {', '.join(invalid)}. "
                                   f"Use one of: {', '.join(sorted(valid))}."}
                )
            queryset = queryset.filter(risk_level__in=requested)
        return queryset

    def destroy(self, request, *args, **kwargs):
        """Resources with incidents cannot be deleted, to preserve security history."""
        try:
            return super().destroy(request, *args, **kwargs)
        except ProtectedError:
            return Response(
                {"error": "This resource has security incidents and cannot be deleted. "
                          "Set its status to 'inactive' instead."},
                status=status.HTTP_409_CONFLICT,
            )
