from datetime import timedelta

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.cache import cache
from django.urls import reverse
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APITestCase

from accounts.roles import ADMIN, ANALYST
from incidents.models import Incident, RemediationTask
from resources.models import CloudResource

User = get_user_model()
PASSWORD = "Str0ng-Test-Pass!"


class DashboardTests(APITestCase):
    """US-07: security dashboard."""

    def setUp(self):
        cache.clear()
        self.admin = User.objects.create_user(username="admin-user", password=PASSWORD)
        self.admin.groups.add(Group.objects.get(name=ADMIN))
        self.analyst = User.objects.create_user(username="analyst", password=PASSWORD)
        self.analyst.groups.add(Group.objects.get(name=ANALYST))
        self.no_role = User.objects.create_user(username="newhire", password=PASSWORD)
        self.url = reverse("dashboard")

        # Resources: Low, Medium, High, Critical
        CloudResource.objects.create(name="dev-box", resource_type="EC2", environment="development", is_encrypted=True)
        self.prod_api = CloudResource.objects.create(
            name="prod-api", resource_type="EC2", environment="production", is_encrypted=True
        )
        CloudResource.objects.create(
            name="public-site", resource_type="S3", environment="production", is_public=True, is_encrypted=True
        )
        self.customer_db = CloudResource.objects.create(
            name="customer-db", resource_type="RDS", environment="production",
            is_public=True, is_encrypted=False, has_sensitive_data=True,
        )

        # Incidents
        def incident(title, severity, status_, **extra):
            return Incident.objects.create(title=title, description="-", resource=self.customer_db,
                                           severity=severity, status=status_, reported_by=self.analyst, **extra)

        incident("Data leak", "Critical", "open")
        self.investigating = incident("Odd traffic", "High", "investigating")
        resolved = incident("Weak password", "Low", "resolved", resolution_notes="Reset.")
        # Resolved 6 hours after it was reported
        Incident.objects.filter(id=resolved.id).update(
            created_at=timezone.now() - timedelta(hours=10), resolved_at=timezone.now() - timedelta(hours=4)
        )

        # Tasks
        today = timezone.localdate()
        RemediationTask.objects.create(incident=self.investigating, title="Overdue", assigned_to=self.analyst,
                                       due_date=today - timedelta(days=2))
        RemediationTask.objects.create(incident=self.investigating, title="Upcoming", assigned_to=self.admin,
                                       due_date=today + timedelta(days=2), status="in_progress")
        RemediationTask.objects.create(incident=self.investigating, title="Finished", assigned_to=self.analyst,
                                       status="done")

        # Failed logins (recorded by the audit trail)
        for _ in range(3):
            self.client.post(reverse("login"), {"username": "admin-user", "password": "guess"})
        self.client.post(reverse("login"), {"username": "root", "password": "guess"})

    def get_dashboard(self, user):
        self.client.force_authenticate(user)
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        return response.data

    # --- Access ---------------------------------------------------------------
    def test_analyst_can_view_dashboard(self):
        self.get_dashboard(self.analyst)

    def test_user_without_role_cannot_view_dashboard(self):
        self.client.force_authenticate(self.no_role)
        self.assertEqual(self.client.get(self.url).status_code, status.HTTP_403_FORBIDDEN)

    def test_anonymous_user_cannot_view_dashboard(self):
        self.assertIn(self.client.get(self.url).status_code,
                      (status.HTTP_401_UNAUTHORIZED, status.HTTP_403_FORBIDDEN))

    def test_security_activity_is_admin_only(self):
        self.assertIn("security_activity", self.get_dashboard(self.admin))
        self.assertNotIn("security_activity", self.get_dashboard(self.analyst))

    # --- Resources --------------------------------------------------------------
    def test_resource_summary(self):
        resources = self.get_dashboard(self.analyst)["resources"]
        self.assertEqual(resources["total"], 4)
        self.assertEqual(resources["by_risk_level"], {"Low": 1, "Medium": 1, "High": 1, "Critical": 1})
        self.assertEqual(resources["by_environment"], {"development": 1, "staging": 0, "production": 3})
        self.assertEqual(resources["public"], 2)
        self.assertEqual(resources["unencrypted"], 1)

    def test_top_riskiest_is_sorted_highest_first(self):
        top = self.get_dashboard(self.analyst)["resources"]["top_riskiest"]
        self.assertEqual([r["name"] for r in top], ["customer-db", "public-site", "prod-api"])
        self.assertEqual(top[0]["risk_score"], 100)

    # --- Incidents --------------------------------------------------------------
    def test_incident_summary(self):
        incidents = self.get_dashboard(self.analyst)["incidents"]
        self.assertEqual(incidents["total"], 3)
        self.assertEqual(incidents["active"], 2)
        self.assertEqual(incidents["active_by_severity"], {"Low": 0, "Medium": 0, "High": 1, "Critical": 1})
        self.assertEqual(incidents["by_status"],
                         {"open": 1, "investigating": 1, "resolved": 1, "closed": 0})
        self.assertEqual(incidents["unresolved_critical"], 1)

    def test_average_time_to_resolve(self):
        incidents = self.get_dashboard(self.analyst)["incidents"]
        self.assertEqual(incidents["average_hours_to_resolve"], 6.0)
        self.assertEqual(incidents["average_minutes_to_resolve"], 360)

    # --- Tasks ------------------------------------------------------------------
    def test_task_summary(self):
        tasks = self.get_dashboard(self.analyst)["tasks"]
        self.assertEqual(tasks["total"], 3)
        self.assertEqual(tasks["by_status"], {"todo": 1, "in_progress": 1, "done": 1})
        self.assertEqual(tasks["overdue"], 1)

    def test_my_open_tasks_is_personal(self):
        self.assertEqual(self.get_dashboard(self.analyst)["tasks"]["my_open_tasks"], 1)
        self.assertEqual(self.get_dashboard(self.admin)["tasks"]["my_open_tasks"], 1)

    # --- Security activity -------------------------------------------------------
    def test_failed_logins_and_targets(self):
        activity = self.get_dashboard(self.admin)["security_activity"]
        self.assertEqual(activity["failed_logins_last_24h"], 4)
        self.assertEqual(activity["most_targeted_usernames"][0], {"username": "admin-user", "attempts": 3})

    # --- Empty system --------------------------------------------------------------
    def test_dashboard_works_with_no_data(self):
        RemediationTask.objects.all().delete()
        Incident.objects.all().delete()
        CloudResource.objects.all().delete()
        data = self.get_dashboard(self.analyst)
        self.assertEqual(data["resources"]["total"], 0)
        self.assertEqual(data["resources"]["top_riskiest"], [])
        self.assertIsNone(data["incidents"]["average_hours_to_resolve"])
