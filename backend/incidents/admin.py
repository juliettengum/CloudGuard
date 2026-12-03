from django.contrib import admin

from .models import Incident, RemediationTask


@admin.register(Incident)
class IncidentAdmin(admin.ModelAdmin):
    list_display = ("title", "severity", "status", "resource", "reported_by", "created_at")
    list_filter = ("severity", "status")
    search_fields = ("title", "description")
    readonly_fields = ("reported_by", "created_at", "updated_at", "resolved_at")


@admin.register(RemediationTask)
class RemediationTaskAdmin(admin.ModelAdmin):
    list_display = ("title", "incident", "assigned_to", "status", "due_date")
    list_filter = ("status",)
    search_fields = ("title", "description")
    readonly_fields = ("created_by", "created_at", "updated_at", "completed_at")
