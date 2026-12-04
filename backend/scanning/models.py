from django.conf import settings
from django.db import models


class ScanRun(models.Model):
    """One run of the security scanner (US-03)."""

    DEMO = "demo"
    AWS = "aws"
    MODES = [(DEMO, "Demo data"), (AWS, "AWS account")]

    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    STATUSES = [(RUNNING, "Running"), (COMPLETED, "Completed"), (FAILED, "Failed")]

    mode = models.CharField(max_length=10, choices=MODES)
    region = models.CharField(max_length=30, blank=True)
    status = models.CharField(max_length=20, choices=STATUSES, default=RUNNING)
    started_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="scan_runs"
    )
    started_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    resources_found = models.PositiveIntegerField(default=0)
    resources_created = models.PositiveIntegerField(default=0)
    resources_updated = models.PositiveIntegerField(default=0)
    critical_found = models.PositiveIntegerField(default=0)
    error_message = models.TextField(blank=True)

    class Meta:
        ordering = ["-started_at", "-id"]

    def __str__(self):
        return f"{self.get_mode_display()} scan {self.started_at:%Y-%m-%d %H:%M} ({self.status})"
