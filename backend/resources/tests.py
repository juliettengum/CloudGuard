from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase

from accounts.roles import ADMIN, ANALYST

from .models import CloudResource

User = get_user_model()


class CloudResourceAPITests(APITestCase):
    """Tests for US-02: Manage Cloud Resources."""

    def setUp(self):
        # The general CRUD tests run as an Admin, who has full access.
        self.user = User.objects.create_user(username="admin-user", password="Str0ng-Test-Pass!")
        self.user.groups.add(Group.objects.get(name=ADMIN))
        self.list_url = reverse("cloud-resource-list")
        self.resource = CloudResource.objects.create(
            name="web-server-01", resource_type="EC2", environment="production"
        )
        self.detail_url = reverse("cloud-resource-detail", args=[self.resource.id])

    # --- Security: anonymous users are blocked ---------------------------
    def test_anonymous_user_cannot_list_resources(self):
        response = self.client.get(self.list_url)
        self.assertIn(response.status_code, (status.HTTP_401_UNAUTHORIZED, status.HTTP_403_FORBIDDEN))

    def test_anonymous_user_cannot_create_resource(self):
        response = self.client.post(self.list_url, {"name": "x", "resource_type": "S3", "environment": "development"})
        self.assertIn(response.status_code, (status.HTTP_401_UNAUTHORIZED, status.HTTP_403_FORBIDDEN))
        self.assertEqual(CloudResource.objects.count(), 1)

    # --- CRUD for authenticated users ------------------------------------
    def test_authenticated_user_can_list_resources(self):
        self.client.force_authenticate(self.user)
        response = self.client.get(self.list_url)
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data[0]["name"], "web-server-01")

    def test_create_resource_defaults_to_active(self):
        self.client.force_authenticate(self.user)
        response = self.client.post(
            self.list_url,
            {"name": "backups", "resource_type": "S3", "environment": "staging"},
        )
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(response.data["status"], "active")

    def test_invalid_resource_type_is_rejected(self):
        self.client.force_authenticate(self.user)
        response = self.client.post(
            self.list_url,
            {"name": "bad", "resource_type": "MAINFRAME", "environment": "staging"},
        )
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_update_resource_status(self):
        self.client.force_authenticate(self.user)
        response = self.client.patch(self.detail_url, {"status": "maintenance"})
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.resource.refresh_from_db()
        self.assertEqual(self.resource.status, "maintenance")

    def test_read_only_fields_cannot_be_changed(self):
        self.client.force_authenticate(self.user)
        original_created = self.resource.created_at
        self.client.patch(self.detail_url, {"created_at": "2000-01-01T00:00:00Z"})
        self.resource.refresh_from_db()
        self.assertEqual(self.resource.created_at, original_created)

    def test_delete_resource(self):
        self.client.force_authenticate(self.user)
        response = self.client.delete(self.detail_url)
        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        self.assertFalse(CloudResource.objects.filter(id=self.resource.id).exists())


class RoleBasedAccessTests(APITestCase):
    """US-01: Admins have full access, Analysts are read-only, no role means no access."""

    def setUp(self):
        self.resource = CloudResource.objects.create(
            name="db-01", resource_type="RDS", environment="production"
        )
        self.list_url = reverse("cloud-resource-list")
        self.detail_url = reverse("cloud-resource-detail", args=[self.resource.id])
        self.new_resource = {"name": "logs", "resource_type": "S3", "environment": "development"}

        self.analyst = User.objects.create_user(username="analyst", password="Str0ng-Test-Pass!")
        self.analyst.groups.add(Group.objects.get(name=ANALYST))
        self.no_role = User.objects.create_user(username="newhire", password="Str0ng-Test-Pass!")
        self.superuser = User.objects.create_superuser(username="root", password="Str0ng-Test-Pass!")

    def test_roles_are_created_by_migration(self):
        self.assertTrue(Group.objects.filter(name=ADMIN).exists())
        self.assertTrue(Group.objects.filter(name=ANALYST).exists())

    # --- Analyst: read-only ----------------------------------------------
    def test_analyst_can_list_and_view_resources(self):
        self.client.force_authenticate(self.analyst)
        self.assertEqual(self.client.get(self.list_url).status_code, status.HTTP_200_OK)
        self.assertEqual(self.client.get(self.detail_url).status_code, status.HTTP_200_OK)

    def test_analyst_cannot_create_resource(self):
        self.client.force_authenticate(self.analyst)
        response = self.client.post(self.list_url, self.new_resource)
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(CloudResource.objects.count(), 1)

    def test_analyst_cannot_update_resource(self):
        self.client.force_authenticate(self.analyst)
        response = self.client.patch(self.detail_url, {"status": "inactive"})
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.resource.refresh_from_db()
        self.assertEqual(self.resource.status, "active")

    def test_analyst_cannot_delete_resource(self):
        self.client.force_authenticate(self.analyst)
        response = self.client.delete(self.detail_url)
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.assertTrue(CloudResource.objects.filter(id=self.resource.id).exists())

    # --- No role: no access ----------------------------------------------
    def test_user_without_role_cannot_view_resources(self):
        self.client.force_authenticate(self.no_role)
        response = self.client.get(self.list_url)
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    # --- Superuser: always Admin -----------------------------------------
    def test_superuser_has_full_access(self):
        self.client.force_authenticate(self.superuser)
        response = self.client.post(self.list_url, self.new_resource)
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
