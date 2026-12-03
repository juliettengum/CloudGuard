from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import IncidentViewSet, RemediationTaskViewSet

router = DefaultRouter()
router.register("incidents", IncidentViewSet, basename="incident")
router.register("tasks", RemediationTaskViewSet, basename="remediation-task")

urlpatterns = [
    path("", include(router.urls)),
]
