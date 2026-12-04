from rest_framework import serializers

from config.fields import CaseInsensitiveChoiceField

from .models import ScanRun


class ScanRunSerializer(serializers.ModelSerializer):
    started_by = serializers.CharField(source="started_by.username", read_only=True, default=None)

    class Meta:
        model = ScanRun
        fields = [
            "id",
            "mode",
            "region",
            "status",
            "started_by",
            "started_at",
            "finished_at",
            "resources_found",
            "resources_created",
            "resources_updated",
            "critical_found",
            "error_message",
        ]
        read_only_fields = fields


class StartScanSerializer(serializers.Serializer):
    mode = CaseInsensitiveChoiceField(choices=ScanRun.MODES, required=False)
    region = serializers.RegexField(r"^[a-z]{2}(-[a-z]+)+-\d$", required=False,
                                    error_messages={"invalid": "Use an AWS region such as us-east-1."})
