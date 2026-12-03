from django.contrib import admin

from .models import CloudResource


@admin.register(CloudResource)
class CloudResourceAdmin(admin.ModelAdmin):
    list_display = ("name", "resource_type", "environment", "status", "updated_at")
    list_filter = ("resource_type", "environment", "status")
    search_fields = ("name", "description")
