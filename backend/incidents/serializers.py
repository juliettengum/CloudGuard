from django.utils import timezone
from rest_framework import serializers

from .models import Incident


class IncidentSerializer(serializers.ModelSerializer):
    resource_name = serializers.CharField(source="resource.name", read_only=True)
    reported_by = serializers.CharField(source="reported_by.username", read_only=True, default=None)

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
            "reported_by",
            "created_at",
            "updated_at",
            "resolved_at",
        ]
        read_only_fields = ["id", "reported_by", "created_at", "updated_at", "resolved_at"]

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
