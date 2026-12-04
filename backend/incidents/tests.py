from datetime import timedelta

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.urls import reverse
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APITestCase

from accounts.roles import ADMIN, ANALYST
from resources.models import CloudResource

from .models import Incident, RemediationTask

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



class RemediationTaskTestBase(IncidentTestBase):
    def setUp(self):
        super().setUp()
        self.analyst2 = User.objects.create_user(username="analyst2", password="Str0ng-Test-Pass!")
        self.analyst2.groups.add(Group.objects.get(name=ANALYST))
        self.incident = self.make_incident(status="investigating")
        self.tasks_url = reverse("remediation-task-list")
        self.today = timezone.localdate()

    def make_task(self, **overrides):
        data = dict(incident=self.incident, title="Rotate database password",
                    assigned_to=self.analyst, created_by=self.admin)
        data.update(overrides)
        return RemediationTask.objects.create(**data)

    def task_url(self, task):
        return reverse("remediation-task-detail", args=[task.id])

    def new_task_data(self, **overrides):
        data = {"incident": self.incident.id, "title": "Block attacker IP", "assigned_to": self.analyst.id,
                "due_date": str(self.today + timedelta(days=3))}
        data.update(overrides)
        return data


class AssignTaskTests(RemediationTaskTestBase):
    """US-06: Admins create and assign tasks."""

    def test_admin_can_assign_task(self):
        self.client.force_authenticate(self.admin)
        response = self.client.post(self.tasks_url, self.new_task_data(), format="json")
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(response.data["assigned_to_username"], "analyst")
        self.assertEqual(response.data["status"], "todo")
        self.assertEqual(response.data["created_by"], "admin-user")

    def test_analyst_cannot_create_task(self):
        self.client.force_authenticate(self.analyst)
        response = self.client.post(self.tasks_url, self.new_task_data(), format="json")
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_cannot_assign_to_user_without_role(self):
        self.client.force_authenticate(self.admin)
        response = self.client.post(self.tasks_url, self.new_task_data(assigned_to=self.no_role.id), format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("assigned_to", response.data)

    def test_cannot_assign_to_inactive_user(self):
        self.analyst2.is_active = False
        self.analyst2.save()
        self.client.force_authenticate(self.admin)
        response = self.client.post(self.tasks_url, self.new_task_data(assigned_to=self.analyst2.id), format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_due_date_cannot_be_in_the_past(self):
        self.client.force_authenticate(self.admin)
        response = self.client.post(
            self.tasks_url, self.new_task_data(due_date=str(self.today - timedelta(days=1))), format="json"
        )
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_cannot_add_task_to_closed_incident(self):
        closed = self.make_incident(status="closed", resolution_notes="Done.")
        self.client.force_authenticate(self.admin)
        response = self.client.post(self.tasks_url, self.new_task_data(incident=closed.id), format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_admin_can_reassign_task(self):
        task = self.make_task()
        self.client.force_authenticate(self.admin)
        response = self.client.patch(self.task_url(task), {"assigned_to": self.analyst2.id}, format="json")
        self.assertEqual(response.data["assigned_to_username"], "analyst2")


class UpdateTaskTests(RemediationTaskTestBase):
    """US-06: assignees update their own task status."""

    def test_assignee_can_update_status(self):
        task = self.make_task()
        self.client.force_authenticate(self.analyst)
        response = self.client.patch(self.task_url(task), {"status": "in_progress"}, format="json")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["status"], "in_progress")

    def test_completing_task_records_time(self):
        task = self.make_task()
        self.client.force_authenticate(self.analyst)
        response = self.client.patch(self.task_url(task), {"status": "done"}, format="json")
        self.assertIsNotNone(response.data["completed_at"])

    def test_reopening_task_clears_completion_time(self):
        task = self.make_task(status="done", completed_at=timezone.now())
        self.client.force_authenticate(self.analyst)
        response = self.client.patch(self.task_url(task), {"status": "in_progress"}, format="json")
        self.assertIsNone(response.data["completed_at"])

    def test_analyst_cannot_update_someone_elses_task(self):
        task = self.make_task(assigned_to=self.analyst2)
        self.client.force_authenticate(self.analyst)
        response = self.client.patch(self.task_url(task), {"status": "done"}, format="json")
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_analyst_cannot_reassign_own_task(self):
        task = self.make_task()
        self.client.force_authenticate(self.analyst)
        response = self.client.patch(self.task_url(task), {"assigned_to": self.analyst2.id}, format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        task.refresh_from_db()
        self.assertEqual(task.assigned_to, self.analyst)

    def test_analyst_cannot_delete_task(self):
        task = self.make_task()
        self.client.force_authenticate(self.analyst)
        response = self.client.delete(self.task_url(task))
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_analyst_can_view_all_tasks(self):
        self.make_task()
        self.make_task(assigned_to=self.analyst2)
        self.client.force_authenticate(self.analyst)
        self.assertEqual(len(self.client.get(self.tasks_url).data), 2)

    def test_user_without_role_cannot_see_tasks(self):
        self.client.force_authenticate(self.no_role)
        self.assertEqual(self.client.get(self.tasks_url).status_code, status.HTTP_403_FORBIDDEN)


class TaskIncidentRulesTests(RemediationTaskTestBase):
    """US-06: tasks and the incident workflow work together."""

    def test_incident_cannot_be_resolved_with_unfinished_tasks(self):
        self.make_task(status="in_progress")
        self.client.force_authenticate(self.analyst)
        response = self.change_status(self.incident, "resolved", resolution_notes="Fixed.")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("not done", response.data["status"][0])

    def test_incident_can_be_resolved_when_all_tasks_done(self):
        self.make_task(status="done")
        self.client.force_authenticate(self.analyst)
        response = self.change_status(self.incident, "resolved", resolution_notes="Fixed.")
        self.assertEqual(response.status_code, status.HTTP_200_OK)

    def test_incident_shows_tasks_remaining(self):
        self.make_task()
        self.make_task(status="done")
        self.client.force_authenticate(self.analyst)
        response = self.client.get(self.detail_url(self.incident))
        self.assertEqual(response.data["tasks_remaining"], 1)


class TaskFilterTests(RemediationTaskTestBase):
    """US-06: overdue flag and filters."""

    def setUp(self):
        super().setUp()
        yesterday = self.today - timedelta(days=1)
        self.make_task(title="mine-overdue", due_date=yesterday)
        self.make_task(title="mine-done-late", due_date=yesterday, status="done")
        self.make_task(title="theirs-upcoming", assigned_to=self.analyst2, due_date=self.today + timedelta(days=5))
        self.make_task(title="theirs-no-date", assigned_to=self.analyst2, status="in_progress")
        self.client.force_authenticate(self.analyst)

    def titles(self, **params):
        return sorted(item["title"] for item in self.client.get(self.tasks_url, params).data)

    def test_overdue_flag(self):
        tasks = {item["title"]: item["is_overdue"] for item in self.client.get(self.tasks_url).data}
        self.assertTrue(tasks["mine-overdue"])
        self.assertFalse(tasks["mine-done-late"])  # finished tasks are never overdue
        self.assertFalse(tasks["theirs-upcoming"])
        self.assertFalse(tasks["theirs-no-date"])

    def test_filter_my_tasks(self):
        self.assertEqual(self.titles(assigned_to="me"), ["mine-done-late", "mine-overdue"])

    def test_filter_overdue(self):
        self.assertEqual(self.titles(overdue="true"), ["mine-overdue"])

    def test_filter_by_status(self):
        self.assertEqual(self.titles(status="todo,in_progress"),
                         ["mine-overdue", "theirs-no-date", "theirs-upcoming"])

    def test_invalid_filter_is_rejected(self):
        self.assertEqual(self.client.get(self.tasks_url, {"overdue": "maybe"}).status_code, 400)


class CaseInsensitiveInputTests(IncidentTestBase):
    """Users can type choices in any capitalization."""

    def test_severity_and_status_accept_any_capitalization(self):
        self.client.force_authenticate(self.analyst)
        response = self.client.post(self.list_url, {
            "title": "Test", "description": "-", "resource": self.resource.id, "severity": "critical",
        }, format="json")
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(response.data["severity"], "Critical")
        incident = Incident.objects.get(id=response.data["id"])
        response = self.change_status(incident, "INVESTIGATING")
        self.assertEqual(response.data["status"], "investigating")

    def test_resource_fields_accept_any_capitalization(self):
        self.client.force_authenticate(self.admin)
        response = self.client.post(reverse("cloud-resource-list"), {
            "name": "x", "resource_type": "s3", "environment": "Production", "status": "ACTIVE",
        }, format="json")
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual((response.data["resource_type"], response.data["environment"], response.data["status"]),
                         ("S3", "production", "active"))

    def test_unknown_values_are_still_rejected(self):
        self.client.force_authenticate(self.analyst)
        response = self.client.post(self.list_url, {
            "title": "Test", "description": "-", "resource": self.resource.id, "severity": "extreme",
        }, format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
