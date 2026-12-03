from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase

from accounts.roles import ADMIN, ANALYST

from .models import CloudResource
from .risk import calculate_risk_score, risk_level_for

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


class RiskCalculationTests(TestCase):
    """US-04: the scoring rules themselves."""

    def test_safest_resource_scores_zero(self):
        score = calculate_risk_score("development", is_public=False, is_encrypted=True, has_sensitive_data=False)
        self.assertEqual(score, 0)

    def test_riskiest_resource_scores_one_hundred(self):
        score = calculate_risk_score("production", is_public=True, is_encrypted=False, has_sensitive_data=True)
        self.assertEqual(score, 100)

    def test_each_factor_adds_its_points(self):
        base = dict(environment="development", is_public=False, is_encrypted=True, has_sensitive_data=False)
        self.assertEqual(calculate_risk_score(**{**base, "is_public": True}), 35)
        self.assertEqual(calculate_risk_score(**{**base, "environment": "production"}), 25)
        self.assertEqual(calculate_risk_score(**{**base, "environment": "staging"}), 10)
        self.assertEqual(calculate_risk_score(**{**base, "is_encrypted": False}), 20)
        self.assertEqual(calculate_risk_score(**{**base, "has_sensitive_data": True}), 20)

    def test_risk_level_boundaries(self):
        self.assertEqual(risk_level_for(0), "Low")
        self.assertEqual(risk_level_for(24), "Low")
        self.assertEqual(risk_level_for(25), "Medium")
        self.assertEqual(risk_level_for(49), "Medium")
        self.assertEqual(risk_level_for(50), "High")
        self.assertEqual(risk_level_for(74), "High")
        self.assertEqual(risk_level_for(75), "Critical")
        self.assertEqual(risk_level_for(100), "Critical")


class RiskScoringAPITests(APITestCase):
    """US-04: risk scores through the API."""

    def setUp(self):
        self.admin = User.objects.create_user(username="admin-user", password="Str0ng-Test-Pass!")
        self.admin.groups.add(Group.objects.get(name=ADMIN))
        self.analyst = User.objects.create_user(username="analyst", password="Str0ng-Test-Pass!")
        self.analyst.groups.add(Group.objects.get(name=ANALYST))
        self.list_url = reverse("cloud-resource-list")

        # One resource at each risk level.
        self.low = CloudResource.objects.create(
            name="dev-box", resource_type="EC2", environment="development", is_encrypted=True
        )
        self.medium = CloudResource.objects.create(
            name="prod-api", resource_type="EC2", environment="production", is_encrypted=True
        )
        self.high = CloudResource.objects.create(
            name="public-site", resource_type="S3", environment="production", is_public=True, is_encrypted=True
        )
        self.critical = CloudResource.objects.create(
            name="customer-db", resource_type="RDS", environment="production",
            is_public=True, is_encrypted=False, has_sensitive_data=True,
        )

    def names(self, response):
        return [item["name"] for item in response.data]

    def test_score_is_calculated_when_resource_is_created(self):
        self.client.force_authenticate(self.admin)
        response = self.client.post(self.list_url, {
            "name": "records", "resource_type": "S3", "environment": "production",
            "is_public": True, "is_encrypted": True, "has_sensitive_data": True,
        }, format="json")
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(response.data["risk_score"], 80)
        self.assertEqual(response.data["risk_level"], "Critical")

    def test_missing_encryption_is_assumed_unencrypted(self):
        """Safer default: unknown encryption counts as a risk until confirmed."""
        self.client.force_authenticate(self.admin)
        response = self.client.post(
            self.list_url,
            {"name": "unknown", "resource_type": "S3", "environment": "development"},
            format="json",
        )
        self.assertFalse(response.data["is_encrypted"])
        self.assertEqual(response.data["risk_score"], 20)

    def test_score_updates_when_risk_factors_change(self):
        self.client.force_authenticate(self.admin)
        url = reverse("cloud-resource-detail", args=[self.critical.id])
        response = self.client.patch(url, {"is_public": False, "is_encrypted": True})
        self.assertEqual(response.data["risk_score"], 45)
        self.assertEqual(response.data["risk_level"], "Medium")

    def test_score_cannot_be_set_by_hand(self):
        self.client.force_authenticate(self.admin)
        url = reverse("cloud-resource-detail", args=[self.critical.id])
        self.client.patch(url, {"risk_score": 0, "risk_level": "Low"})
        self.critical.refresh_from_db()
        self.assertEqual(self.critical.risk_score, 100)
        self.assertEqual(self.critical.risk_level, "Critical")

    def test_filter_by_one_risk_level(self):
        self.client.force_authenticate(self.analyst)
        response = self.client.get(self.list_url, {"risk_level": "Critical"})
        self.assertEqual(self.names(response), ["customer-db"])

    def test_filter_by_several_risk_levels(self):
        self.client.force_authenticate(self.analyst)
        response = self.client.get(self.list_url, {"risk_level": "high,critical"})
        self.assertEqual(sorted(self.names(response)), ["customer-db", "public-site"])

    def test_invalid_risk_level_is_rejected(self):
        self.client.force_authenticate(self.analyst)
        response = self.client.get(self.list_url, {"risk_level": "Extreme"})
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_sort_by_highest_risk_first(self):
        self.client.force_authenticate(self.analyst)
        response = self.client.get(self.list_url, {"ordering": "-risk_score"})
        self.assertEqual(self.names(response), ["customer-db", "public-site", "prod-api", "dev-box"])

    def test_analyst_can_see_scores(self):
        self.client.force_authenticate(self.analyst)
        response = self.client.get(reverse("cloud-resource-detail", args=[self.critical.id]))
        self.assertEqual(response.data["risk_score"], 100)

    def test_analyst_cannot_change_risk_factors(self):
        self.client.force_authenticate(self.analyst)
        url = reverse("cloud-resource-detail", args=[self.critical.id])
        response = self.client.patch(url, {"is_public": False})
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.critical.refresh_from_db()
        self.assertTrue(self.critical.is_public)
