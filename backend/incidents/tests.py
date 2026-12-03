from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase

from accounts.roles import ADMIN, ANALYST
from resources.models import CloudResource

from .models import Incident

User = get_user_model()


class IncidentTestBase(APITestCase):
    def setUp(self):
        self.admin = User.objects.create_user(username="admin-user", password="Str0ng-Test-Pass!")
        self.admin.groups.add(Group.objects.get(name=ADMIN))
        self.analyst = User.objects.create_user(username="analyst", password="Str0ng-Test-Pass!")
        self.analyst.groups.add(Group.objects.get(name=ANALYST))
        self.no_role = User.objects.create_user(username="newhire", password="Str0ng-Test-Pass!")

        self.resource = CloudResource.objects.create(name="customer-db", resource_type="RDS", environment="production")
        self.other_resource = CloudResource.objects.create(name="dev-box", resource_type="EC2", environment="development")
        self.list_url = reverse("incident-list")

    def make_incident(self, **overrides):
        data = dict(title="Suspicious login", description="Many failed logins from one IP.",
                    resource=self.resource, severity="High", reported_by=self.analyst)
        data.update(overrides)
        return Incident.objects.create(**data)

    def detail_url(self, incident):
        return reverse("incident-detail", args=[incident.id])

    def change_status(self, incident, new_status, **extra):
        return self.client.patch(self.detail_url(incident), {"status": new_status, **extra}, format="json")


class ReportIncidentTests(IncidentTestBase):
    """US-05: reporting incidents."""

    def new_incident_data(self, **overrides):
        data = {"title": "Public bucket found", "description": "Bucket readable by anyone.",
                "resource": self.resource.id, "severity": "Critical"}
        data.update(overrides)
        return data

    def test_analyst_can_report_incident(self):
        self.client.force_authenticate(self.analyst)
        response = self.client.post(self.list_url, self.new_incident_data(), format="json")
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(response.data["status"], "open")
        self.assertEqual(response.data["resource_name"], "customer-db")

    def test_reporter_is_recorded_automatically(self):
        self.client.force_authenticate(self.analyst)
        response = self.client.post(self.list_url, self.new_incident_data(), format="json")
        self.assertEqual(response.data["reported_by"], "analyst")

    def test_reporter_cannot_be_faked(self):
        self.client.force_authenticate(self.analyst)
        response = self.client.post(self.list_url, self.new_incident_data(reported_by="admin-user"), format="json")
        self.assertEqual(response.data["reported_by"], "analyst")

    def test_new_incident_must_start_open(self):
        self.client.force_authenticate(self.admin)
        response = self.client.post(self.list_url, self.new_incident_data(status="closed"), format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_invalid_severity_is_rejected(self):
        self.client.force_authenticate(self.analyst)
        response = self.client.post(self.list_url, self.new_incident_data(severity="Apocalyptic"), format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_unknown_resource_is_rejected(self):
        self.client.force_authenticate(self.analyst)
        response = self.client.post(self.list_url, self.new_incident_data(resource=9999), format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)


class IncidentWorkflowTests(IncidentTestBase):
    """US-05: Open -> Investigating -> Resolved -> Closed."""

    def test_full_workflow(self):
        self.client.force_authenticate(self.analyst)
        incident = self.make_incident()
        self.assertEqual(self.change_status(incident, "investigating").status_code, 200)
        response = self.change_status(incident, "resolved", resolution_notes="Blocked the IP and reset passwords.")
        self.assertEqual(response.status_code, 200)
        self.assertIsNotNone(response.data["resolved_at"])
        self.assertEqual(self.change_status(incident, "closed").status_code, 200)

    def test_cannot_skip_from_open_to_closed(self):
        self.client.force_authenticate(self.admin)
        incident = self.make_incident()
        response = self.change_status(incident, "closed")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("investigating", response.data["status"][0])

    def test_cannot_skip_from_open_to_resolved(self):
        self.client.force_authenticate(self.admin)
        incident = self.make_incident()
        response = self.change_status(incident, "resolved", resolution_notes="Fixed.")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_resolving_requires_notes(self):
        self.client.force_authenticate(self.analyst)
        incident = self.make_incident(status="investigating")
        response = self.change_status(incident, "resolved")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("resolution_notes", response.data)

    def test_blank_notes_do_not_count(self):
        self.client.force_authenticate(self.analyst)
        incident = self.make_incident(status="investigating")
        response = self.change_status(incident, "resolved", resolution_notes="   ")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_resolved_incident_can_be_reopened(self):
        self.client.force_authenticate(self.analyst)
        incident = self.make_incident(status="investigating")
        self.change_status(incident, "resolved", resolution_notes="Patched.")
        response = self.change_status(incident, "investigating")
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data["resolved_at"])

    def test_closed_incident_cannot_change(self):
        self.client.force_authenticate(self.admin)
        incident = self.make_incident(status="closed", resolution_notes="Done.")
        response = self.change_status(incident, "investigating")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_resolved_time_cannot_be_set_by_hand(self):
        self.client.force_authenticate(self.admin)
        incident = self.make_incident()
        self.client.patch(self.detail_url(incident), {"resolved_at": "2020-01-01T00:00:00Z"}, format="json")
        incident.refresh_from_db()
        self.assertIsNone(incident.resolved_at)


class IncidentPermissionTests(IncidentTestBase):
    """US-05: Admins and Analysts report and update; only Admins delete."""

    def test_analyst_cannot_delete_incident(self):
        self.client.force_authenticate(self.analyst)
        incident = self.make_incident()
        response = self.client.delete(self.detail_url(incident))
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.assertTrue(Incident.objects.filter(id=incident.id).exists())

    def test_admin_can_delete_incident(self):
        self.client.force_authenticate(self.admin)
        incident = self.make_incident()
        response = self.client.delete(self.detail_url(incident))
        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)

    def test_user_without_role_cannot_see_incidents(self):
        self.client.force_authenticate(self.no_role)
        self.assertEqual(self.client.get(self.list_url).status_code, status.HTTP_403_FORBIDDEN)

    def test_anonymous_user_cannot_see_incidents(self):
        self.assertIn(self.client.get(self.list_url).status_code,
                      (status.HTTP_401_UNAUTHORIZED, status.HTTP_403_FORBIDDEN))

    def test_resource_with_incidents_cannot_be_deleted(self):
        """Preserve security history."""
        self.client.force_authenticate(self.admin)
        self.make_incident()
        response = self.client.delete(reverse("cloud-resource-detail", args=[self.resource.id]))
        self.assertEqual(response.status_code, status.HTTP_409_CONFLICT)
        self.assertTrue(CloudResource.objects.filter(id=self.resource.id).exists())


class IncidentFilterTests(IncidentTestBase):
    """US-05: filter by status, severity and resource."""

    def setUp(self):
        super().setUp()
        self.make_incident(title="open-critical", severity="Critical")
        self.make_incident(title="open-low", severity="Low")
        self.make_incident(title="investigating-critical", severity="Critical", status="investigating")
        self.make_incident(title="other-resource", severity="High", resource=self.other_resource)
        self.client.force_authenticate(self.analyst)

    def titles(self, **params):
        return sorted(item["title"] for item in self.client.get(self.list_url, params).data)

    def test_filter_by_status_and_severity(self):
        self.assertEqual(self.titles(status="open", severity="critical"), ["open-critical"])

    def test_filter_by_several_severities(self):
        self.assertEqual(self.titles(severity="High,Critical"),
                         ["investigating-critical", "open-critical", "other-resource"])

    def test_filter_by_resource(self):
        self.assertEqual(self.titles(resource=self.other_resource.id), ["other-resource"])

    def test_invalid_filter_is_rejected(self):
        response = self.client.get(self.list_url, {"status": "on-fire"})
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
