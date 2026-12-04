from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework import serializers

from accounts.roles import ANALYST, get_role
from config.fields import CaseInsensitiveChoiceField

from .models import Incident, RemediationTask


class IncidentSerializer(serializers.ModelSerializer):
    serializer_choice_field = CaseInsensitiveChoiceField
    resource_name = serializers.CharField(source="resource.name", read_only=True)
    reported_by = serializers.CharField(source="reported_by.username", read_only=True, default=None)
    tasks_remaining = serializers.SerializerMethodField()

    class Meta:
        model = Incident
        fields = [
            "id",
            "title",
            "description",
            "resource",
            "resource_name",
            "severity",
            "status",
            "resolution_notes",
            "tasks_remaining",
            "reported_by",
            "created_at",
            "updated_at",
            "resolved_at",
        ]
        read_only_fields = ["id", "reported_by", "created_at", "updated_at", "resolved_at"]

    def get_tasks_remaining(self, incident):
        return incident.tasks.exclude(status=RemediationTask.DONE).count()

    def validate(self, attrs):
        incident = self.instance
        new_status = attrs.get("status", incident.status if incident else Incident.OPEN)
        notes = attrs.get("resolution_notes", incident.resolution_notes if incident else "")

        if incident is None:
            # New incidents always start as Open.
            if new_status != Incident.OPEN:
                raise serializers.ValidationError({"status": "New incidents must start as 'open'."})
        elif not incident.can_change_status_to(new_status):
            allowed = sorted(Incident.ALLOWED_TRANSITIONS[incident.status]) or ["none (incident is closed)"]
            raise serializers.ValidationError({
                "status": f"Cannot change status from '{incident.status}' to '{new_status}'. "
                          f"Allowed next status: {', '.join(allowed)}."
            })

        if (
            incident is not None
            and new_status == Incident.RESOLVED
            and incident.status != Incident.RESOLVED
            and incident.tasks.exclude(status=RemediationTask.DONE).exists()
        ):
            raise serializers.ValidationError(
                {"status": "This incident still has remediation tasks that are not done."}
            )

        if new_status == Incident.RESOLVED and not notes.strip():
            raise serializers.ValidationError(
                {"resolution_notes": "Resolution notes are required to resolve an incident."}
            )
        return attrs

    def update(self, instance, validated_data):
        new_status = validated_data.get("status", instance.status)
        if new_status == Incident.RESOLVED and instance.status != Incident.RESOLVED:
            validated_data["resolved_at"] = timezone.now()
        elif new_status == Incident.INVESTIGATING:
            validated_data["resolved_at"] = None  # reopened
        return super().update(instance, validated_data)


class RemediationTaskSerializer(serializers.ModelSerializer):
    serializer_choice_field = CaseInsensitiveChoiceField
    incident_title = serializers.CharField(source="incident.title", read_only=True)
    assigned_to = serializers.PrimaryKeyRelatedField(queryset=get_user_model().objects.filter(is_active=True))
    assigned_to_username = serializers.CharField(source="assigned_to.username", read_only=True)
    created_by = serializers.CharField(source="created_by.username", read_only=True, default=None)
    is_overdue = serializers.BooleanField(read_only=True)

    class Meta:
        model = RemediationTask
        fields = [
            "id",
            "incident",
            "incident_title",
            "title",
            "description",
            "assigned_to",
            "assigned_to_username",
            "status",
            "due_date",
            "is_overdue",
            "created_by",
            "created_at",
            "updated_at",
            "completed_at",
        ]
        read_only_fields = ["id", "created_by", "created_at", "updated_at", "completed_at"]

    def validate_assigned_to(self, user):
        if get_role(user) is None:
            raise serializers.ValidationError("Tasks can only be assigned to users with a CloudGuard role.")
        return user

    def validate(self, attrs):
        request = self.context["request"]

        # Analysts may only change the status of their own tasks.
        if get_role(request.user) == ANALYST:
            other_fields = set(self.initial_data) - {"status"}
            if other_fields:
                raise serializers.ValidationError(
                    {"detail": "Analysts can only update the status of their own tasks."}
                )

        incident = attrs.get("incident", self.instance.incident if self.instance else None)
        if self.instance is None and incident.status == Incident.CLOSED:
            raise serializers.ValidationError({"incident": "Cannot add tasks to a closed incident."})
        if self.instance is not None and "incident" in attrs and attrs["incident"] != self.instance.incident:
            raise serializers.ValidationError({"incident": "A task cannot be moved to another incident."})

        due_date = attrs.get("due_date")
        if due_date is not None and due_date < timezone.localdate() and (
            self.instance is None or due_date != self.instance.due_date
        ):
            raise serializers.ValidationError({"due_date": "The due date cannot be in the past."})
        return attrs

    def update(self, instance, validated_data):
        new_status = validated_data.get("status", instance.status)
        if new_status == RemediationTask.DONE and instance.status != RemediationTask.DONE:
            validated_data["completed_at"] = timezone.now()
        elif new_status != RemediationTask.DONE:
            validated_data["completed_at"] = None
        return super().update(instance, validated_data)
