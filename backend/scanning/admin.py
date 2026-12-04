from django.contrib import admin

from .models import ScanRun


@admin.register(ScanRun)
class ScanRunAdmin(admin.ModelAdmin):
    list_display = ("started_at", "mode", "status", "started_by", "resources_found", "critical_found")
    list_filter = ("mode", "status")

    def has_add_permission(self, request):
        return False  # Scans are started through the API.

    def has_change_permission(self, request, obj=None):
        return False
