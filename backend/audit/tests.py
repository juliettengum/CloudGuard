from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.cache import cache
from django.core.exceptions import PermissionDenied
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase

from accounts.roles import ADMIN, ANALYST
from incidents.models import Incident
from resources.models import CloudResource

from .models import AuditLog

User = get_user_model()
PASSWORD = "Str0ng-Test-Pass!"


class AuditTestBase(APITestCase):
    def setUp(self):
        cache.clear()
        self.admin = User.objects.create_user(username="admin-user", password=PASSWORD)
        self.admin.groups.add(Group.objects.get(name=ADMIN))
        self.analyst = User.objects.create_user(username="analyst", password=PASSWORD)
        self.analyst.groups.add(Group.objects.get(name=ANALYST))
        self.resources_url = reverse("cloud-resource-list")
        self.audit_url = reverse("audit-log-list")

    def latest(self, **filters):
        return AuditLog.objects.filter(**filters).first()


class RecordChangesTests(AuditTestBase):
    """US-08: every create, update and delete is recorded."""

    def test_create_is_recorded_with_user_and_ip(self):
        self.client.force_authenticate(self.admin)
        response = self.client.post(
            self.resources_url,
            {"name": "web-01", "resource_type": "EC2", "environment": "production"},
            format="json", REMOTE_ADDR="203.0.113.7",
        )
        entry = self.latest(action="create", object_type="cloudresource")
        self.assertEqual(entry.actor, self.admin)
        self.assertEqual(entry.actor_username, "admin-user")
        self.assertEqual(entry.object_id, str(response.data["id"]))
        self.assertEqual(entry.ip_address, "203.0.113.7")
        self.assertEqual(entry.changes["name"], [None, "web-01"])

    def test_update_records_old_and_new_values(self):
        resource = CloudResource.objects.create(name="db-01", resource_type="RDS", environment="staging")
        self.client.force_authenticate(self.admin)
        self.client.patch(reverse("cloud-resource-detail", args=[resource.id]), {"is_public": True}, format="json")
        entry = self.latest(action="update", object_type="cloudresource")
        self.assertEqual(entry.changes["is_public"], [False, True])
        self.assertEqual(entry.changes["risk_score"], [30, 65])  # the score change is recorded too
        self.assertNotIn("name", entry.changes)  # unchanged fields are left out
        self.assertNotIn("updated_at", entry.changes)

    def test_save_without_changes_is_not_recorded(self):
        resource = CloudResource.objects.create(name="db-01", resource_type="RDS", environment="staging")
        before = AuditLog.objects.count()
        resource.save()
        self.assertEqual(AuditLog.objects.count(), before)

    def test_delete_is_recorded_with_final_values(self):
        resource = CloudResource.objects.create(name="old-box", resource_type="EC2", environment="development")
        self.client.force_authenticate(self.admin)
        self.client.delete(reverse("cloud-resource-detail", args=[resource.id]))
        entry = self.latest(action="delete")
        self.assertEqual(entry.object_repr, "old-box (EC2)")
        self.assertEqual(entry.changes["name"], ["old-box", None])
        self.assertEqual(entry.actor, self.admin)

    def test_incident_status_change_is_recorded(self):
        resource = CloudResource.objects.create(name="db-01", resource_type="RDS", environment="production")
        incident = Incident.objects.create(
            title="Leak", description="Data exposed.", resource=resource, severity="High", reported_by=self.analyst
        )
        self.client.force_authenticate(self.analyst)
        self.client.patch(reverse("incident-detail", args=[incident.id]), {"status": "investigating"}, format="json")
        entry = self.latest(action="update", object_type="incident")
        self.assertEqual(entry.actor_username, "analyst")
        self.assertEqual(entry.changes["status"], ["open", "investigating"])

    def test_changes_in_admin_site_are_recorded(self):
        superuser = User.objects.create_superuser(username="root", password=PASSWORD)
        self.client.force_login(superuser)
        self.client.post(
            reverse("admin:resources_cloudresource_add"),
            {"name": "via-admin", "resource_type": "S3", "environment": "development", "status": "active"},
        )
        entry = self.latest(action="create", object_type="cloudresource")
        self.assertEqual(entry.object_repr, "via-admin (S3)")
        self.assertEqual(entry.actor, superuser)


class RecordLoginTests(AuditTestBase):
    """US-08: login activity is recorded."""

    def test_successful_login_is_recorded(self):
        self.client.post(reverse("login"), {"username": "analyst", "password": PASSWORD})
        entry = self.latest(action="login")
        self.assertEqual(entry.actor, self.analyst)

    def test_failed_login_is_recorded_without_password(self):
        self.client.post(reverse("login"), {"username": "analyst", "password": "wrong-guess-123"})
        entry = self.latest(action="login_failed")
        self.assertEqual(entry.actor_username, "analyst")
        self.assertIsNone(entry.actor)
        self.assertNotIn("wrong-guess-123", str(entry.changes))

    def test_logout_is_recorded(self):
        self.client.post(reverse("login"), {"username": "analyst", "password": PASSWORD})
        self.client.post(reverse("logout"))
        entry = self.latest(action="logout")
        self.assertEqual(entry.actor, self.analyst)


class TamperProofTests(AuditTestBase):
    """US-08: audit entries cannot be changed or deleted."""

    def setUp(self):
        super().setUp()
        CloudResource.objects.create(name="db-01", resource_type="RDS", environment="production")
        self.entry = AuditLog.objects.first()

    def test_entry_cannot_be_edited(self):
        self.entry.actor_username = "someone-else"
        with self.assertRaises(PermissionDenied):
            self.entry.save()

    def test_entry_cannot_be_deleted(self):
        with self.assertRaises(PermissionDenied):
            self.entry.delete()

    def test_bulk_update_and_delete_are_blocked(self):
        with self.assertRaises(PermissionDenied):
            AuditLog.objects.all().update(actor_username="x")
        with self.assertRaises(PermissionDenied):
            AuditLog.objects.all().delete()

    def test_api_is_read_only(self):
        self.client.force_authenticate(self.admin)
        detail = reverse("audit-log-detail", args=[self.entry.id])
        self.assertEqual(self.client.delete(detail).status_code, status.HTTP_405_METHOD_NOT_ALLOWED)
        self.assertEqual(self.client.patch(detail, {"action": "login"}).status_code,
                         status.HTTP_405_METHOD_NOT_ALLOWED)
        self.assertEqual(self.client.post(self.audit_url, {}).status_code, status.HTTP_405_METHOD_NOT_ALLOWED)

    def test_entries_survive_when_user_is_deleted(self):
        self.client.force_authenticate(self.admin)
        self.client.post(self.resources_url, {"name": "x", "resource_type": "S3", "environment": "staging"},
                         format="json")
        self.admin.delete()
        entry = self.latest(action="create", object_repr="x (S3)")
        self.assertIsNone(entry.actor)
        self.assertEqual(entry.actor_username, "admin-user")


class AuditAccessTests(AuditTestBase):
    """US-08: only Admins can view the audit trail, with filters."""

    def setUp(self):
        super().setUp()
        self.resource = CloudResource.objects.create(name="db-01", resource_type="RDS", environment="production")
        self.client.post(reverse("login"), {"username": "analyst", "password": "nope"})
        self.client.force_authenticate(self.admin)

    def test_admin_can_view_audit_log(self):
        response = self.client.get(self.audit_url)
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertGreaterEqual(len(response.data), 2)

    def test_analyst_cannot_view_audit_log(self):
        self.client.force_authenticate(self.analyst)
        self.assertEqual(self.client.get(self.audit_url).status_code, status.HTTP_403_FORBIDDEN)

    def test_filter_by_action(self):
        response = self.client.get(self.audit_url, {"action": "login_failed"})
        self.assertEqual([e["action"] for e in response.data], ["login_failed"])

    def test_filter_by_object(self):
        response = self.client.get(self.audit_url, {"object_type": "cloudresource", "object_id": self.resource.id})
        self.assertEqual(len(response.data), 1)
        self.assertEqual(response.data[0]["object_repr"], "db-01 (RDS)")

    def test_invalid_action_filter_is_rejected(self):
        self.assertEqual(self.client.get(self.audit_url, {"action": "hack"}).status_code, 400)
