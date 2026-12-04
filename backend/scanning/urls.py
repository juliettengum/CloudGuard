from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .api import ScanRunViewSet

router = DefaultRouter()
router.register("scans", ScanRunViewSet, basename="scan")

urlpatterns = [
    path("", include(router.urls)),
]
