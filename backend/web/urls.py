from django.contrib.auth import views as auth_views
from django.templatetags.static import static
from django.views.generic import RedirectView
from django.urls import path

from . import views

app_name = "web"

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("resources/", views.resources, name="resources"),
    path("incidents/", views.incidents, name="incidents"),
    path("incidents/<int:incident_id>/", views.incident_detail, name="incident-detail"),
    path("tasks/", views.tasks, name="tasks"),
    path("scans/", views.scans, name="scans"),
    path("audit/", views.audit, name="audit"),
    path("login/", views.LoginView.as_view(), name="login"),
    path("logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("health/", views.health, name="health"),
    path("favicon.ico", RedirectView.as_view(url=static("web/favicon.svg"), permanent=True)),
]
