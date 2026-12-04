import logging

from django.db import transaction
from django.utils import timezone

from resources.models import CloudResource

from .models import ScanRun
from .scanners import ScanError, get_scanner

logger = logging.getLogger(__name__)


def run_scan(user, mode, region=None):
    """Run a scan and add or update CloudGuard resources with what it finds."""
    scan = ScanRun.objects.create(mode=mode, region=region or "", started_by=user)
    try:
        scanner = get_scanner(mode, region=region)
        scan.region = scanner.region
        found = scanner.scan()
    except ScanError as exc:
        return _mark_failed(scan, str(exc))
    except Exception:
        # Never leave a scan stuck as "running"; record the failure and keep details in the server log.
        logger.exception("Security scan %s failed unexpectedly", scan.pk)
        return _mark_failed(scan, "The scan failed because of an unexpected error. See the server log for details.")

    now = timezone.now()
    created = updated = 0
    # All-or-nothing: if saving any resource fails, none of the changes are kept.
    with transaction.atomic():
        for item in found:
            resource = CloudResource.objects.filter(cloud_id=item.cloud_id).first()
            if resource is None:
                resource = CloudResource(cloud_id=item.cloud_id, description=item.description)
                created += 1
            else:
                updated += 1
            resource.name = item.name[:150]
            resource.resource_type = item.resource_type
            resource.environment = item.environment
            resource.is_public = item.is_public
            resource.is_encrypted = item.is_encrypted
            # Only raise the sensitivity flag; never clear a flag a person set by hand.
            resource.has_sensitive_data = resource.has_sensitive_data or item.has_sensitive_data
            resource.last_scanned_at = now
            resource.save()

    scan.status = ScanRun.COMPLETED
    scan.resources_found = len(found)
    scan.resources_created = created
    scan.resources_updated = updated
    scan.critical_found = CloudResource.objects.filter(
        cloud_id__in=[item.cloud_id for item in found], risk_level="Critical"
    ).count()
    scan.finished_at = timezone.now()
    scan.save()
    return scan


def _mark_failed(scan, message):
    scan.status = ScanRun.FAILED
    scan.error_message = message
    scan.finished_at = timezone.now()
    scan.save()
    return scan
