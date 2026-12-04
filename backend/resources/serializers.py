

from rest_framework import serializers

from config.fields import CaseInsensitiveChoiceField
from .models import CloudResource


class CloudResourceSerializer(serializers.ModelSerializer):
    serializer_choice_field = CaseInsensitiveChoiceField
    class Meta:
        model = CloudResource
        fields = [
            "id",
            "name",
            "resource_type",
            "environment",
            "status",
            "description",
            "is_public",
            "is_encrypted",
            "has_sensitive_data",
            "risk_score",
            "risk_level",
            "cloud_id",
            "last_scanned_at",
            "created_at",
            "updated_at",
        ]
        read_only_fields = [
            "id",
            "risk_score",
            "risk_level",
            "cloud_id",
            "last_scanned_at",
            "created_at",
            "updated_at",
        ]
