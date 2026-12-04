

# Create your models here.

from django.db import models

from .risk import RISK_LEVELS, calculate_risk_score, risk_level_for


class CloudResource(models.Model):
    RESOURCE_TYPES = [
        ("EC2", "EC2 Instance"),
        ("S3", "S3 Bucket"),
        ("RDS", "RDS Database"),
        ("LAMBDA", "Lambda Function"),
        ("OTHER", "Other"),
    ]

    ENVIRONMENTS = [
        ("development", "Development"),
        ("staging", "Staging"),
        ("production", "Production"),
    ]

    STATUSES = [
        ("active", "Active"),
        ("inactive", "Inactive"),
        ("maintenance", "Maintenance"),
    ]

    name = models.CharField(max_length=150)
    resource_type = models.CharField(
        max_length=20,
        choices=RESOURCE_TYPES,
    )
    environment = models.CharField(
        max_length=20,
        choices=ENVIRONMENTS,
    )
    status = models.CharField(
        max_length=20,
        choices=STATUSES,
        default="active",
    )
    description = models.TextField(blank=True)

    # Risk factors (US-04)
    is_public = models.BooleanField(
        default=False,
        help_text="Can the resource be reached from the public internet?",
    )
    is_encrypted = models.BooleanField(
        # Assume unencrypted until confirmed (safer default for a security tool).
        default=False,
        help_text="Is the resource's data encrypted?",
    )
    has_sensitive_data = models.BooleanField(
        default=False,
        help_text="Does the resource store sensitive or confidential data?",
    )

    # Set when the resource was discovered by a security scan (US-03).
    cloud_id = models.CharField(
        max_length=255,
        unique=True,
        null=True,
        blank=True,
        editable=False,
        help_text="The resource's ID in the cloud provider, e.g. an AWS ARN.",
    )
    last_scanned_at = models.DateTimeField(null=True, blank=True, editable=False)

    # Calculated automatically on save; never edited directly.
    risk_score = models.PositiveSmallIntegerField(default=0, editable=False)
    risk_level = models.CharField(
        max_length=10, choices=RISK_LEVELS, default="Low", editable=False
    )

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def calculate_risk(self):
        """Update risk_score and risk_level from the current risk factors."""
        self.risk_score = calculate_risk_score(
            environment=self.environment,
            is_public=self.is_public,
            is_encrypted=self.is_encrypted,
            has_sensitive_data=self.has_sensitive_data,
        )
        self.risk_level = risk_level_for(self.risk_score)

    def save(self, *args, **kwargs):
        self.calculate_risk()
        update_fields = kwargs.get("update_fields")
        if update_fields is not None:
            kwargs["update_fields"] = {*update_fields, "risk_score", "risk_level"}
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.name} ({self.resource_type})"
