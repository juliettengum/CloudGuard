from django.contrib import admin

from .models import Incident


@admin.register(Incident)
class IncidentAdmin(admin.ModelAdmin):
    list_display = ("title", "severity", "status", "resource", "reported_by", "created_at")
    list_filter = ("severity", "status")
    search_fields = ("title", "description")
    readonly_fields = ("reported_by", "created_at", "updated_at", "resolved_at")
