from django.conf import settings
from rest_framework import mixins, status, viewsets
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from accounts.permissions import RoleBasedPermission
from audit.mixins import AuditUserMixin

from .models import ScanRun
from .serializers import ScanRunSerializer, StartScanSerializer
from .service import run_scan


class ScanRunViewSet(AuditUserMixin, mixins.CreateModelMixin, viewsets.ReadOnlyModelViewSet):
    """Run security scans (Admins) and view scan history (Admins and Analysts) (US-03)."""

    queryset = ScanRun.objects.select_related("started_by")
    serializer_class = ScanRunSerializer
    permission_classes = [IsAuthenticated, RoleBasedPermission]

    def create(self, request, *args, **kwargs):
        options = StartScanSerializer(data=request.data)
        options.is_valid(raise_exception=True)
        mode = options.validated_data.get("mode", settings.CLOUDGUARD_SCAN_MODE)
        region = options.validated_data.get("region", settings.CLOUDGUARD_AWS_REGION)

        scan = run_scan(request.user, mode, region=region)
        code = status.HTTP_201_CREATED if scan.status == ScanRun.COMPLETED else status.HTTP_502_BAD_GATEWAY
        return Response(ScanRunSerializer(scan).data, status=code)
