from django.conf import settings
from django.db import models
from django.utils import timezone

from resources.models import CloudResource


class Incident(models.Model):
    """A security incident affecting a cloud resource (US-05)."""

    SEVERITIES = [
        ("Low", "Low"),
        ("Medium", "Medium"),
        ("High", "High"),
        ("Critical", "Critical"),
    ]

    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    CLOSED = "closed"
    STATUSES = [
        (OPEN, "Open"),
        (INVESTIGATING, "Investigating"),
        (RESOLVED, "Resolved"),
        (CLOSED, "Closed"),
    ]

    # Allowed status changes. An incident cannot skip steps
    # (for example, it cannot go straight from Open to Closed).
    # A resolved incident can be reopened for more investigation.
    ALLOWED_TRANSITIONS = {
        OPEN: {INVESTIGATING},
        INVESTIGATING: {RESOLVED},
        RESOLVED: {CLOSED, INVESTIGATING},
        CLOSED: set(),
    }

    title = models.CharField(max_length=200)
    description = models.TextField()
    resource = models.ForeignKey(
        CloudResource,
        # Keep incident history: a resource with incidents cannot be deleted.
        on_delete=models.PROTECT,
        related_name="incidents",
    )
    severity = models.CharField(max_length=10, choices=SEVERITIES)
    status = models.CharField(max_length=20, choices=STATUSES, default=OPEN)
    resolution_notes = models.TextField(
        blank=True,
        help_text="Required when the incident is resolved: what was done to fix it.",
    )
    reported_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        editable=False,
        related_name="reported_incidents",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    resolved_at = models.DateTimeField(null=True, blank=True, editable=False)

    class Meta:
        ordering = ["-created_at"]

    def can_change_status_to(self, new_status):
        return new_status == self.status or new_status in self.ALLOWED_TRANSITIONS[self.status]

    def __str__(self):
        return f"[{self.severity}] {self.title}"


class RemediationTask(models.Model):
    """A piece of work assigned to someone to fix an incident (US-06)."""

    TODO = "todo"
    IN_PROGRESS = "in_progress"
    DONE = "done"
    STATUSES = [
        (TODO, "To do"),
        (IN_PROGRESS, "In progress"),
        (DONE, "Done"),
    ]

    incident = models.ForeignKey(Incident, on_delete=models.CASCADE, related_name="tasks")
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    assigned_to = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="remediation_tasks",
    )
    status = models.CharField(max_length=20, choices=STATUSES, default=TODO)
    due_date = models.DateField(null=True, blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        editable=False,
        related_name="created_remediation_tasks",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    completed_at = models.DateTimeField(null=True, blank=True, editable=False)

    class Meta:
        ordering = ["due_date", "-created_at"]

    @property
    def is_overdue(self):
        return (
            self.status != self.DONE
            and self.due_date is not None
            and self.due_date < timezone.localdate()
        )

    def __str__(self):
        return f"{self.title} ({self.get_status_display()})"
