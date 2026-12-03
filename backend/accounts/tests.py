from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.cache import cache
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient, APITestCase

from .roles import ANALYST

User = get_user_model()


class AuthenticationTests(APITestCase):
    """Tests for US-01: Secure User Authentication."""

    def setUp(self):
        cache.clear()  # reset the login rate limit between tests
        self.password = "Str0ng-Test-Pass!"
        self.user = User.objects.create_user(username="analyst", password=self.password)
        self.user.groups.add(Group.objects.get(name=ANALYST))
        self.login_url = reverse("login")
        self.logout_url = reverse("logout")
        self.resources_url = reverse("cloud-resource-list")

    # --- Login -------------------------------------------------------------
    def test_login_with_valid_credentials_succeeds(self):
        response = self.client.post(self.login_url, {"username": "analyst", "password": self.password})
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["username"], "analyst")
        self.assertEqual(response.data["role"], ANALYST)

    def test_login_with_wrong_password_is_rejected(self):
        response = self.client.post(self.login_url, {"username": "analyst", "password": "wrong"})
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_login_with_unknown_user_gives_same_error(self):
        """Do not reveal whether a username exists."""
        wrong_password = self.client.post(self.login_url, {"username": "analyst", "password": "wrong"})
        unknown_user = self.client.post(self.login_url, {"username": "nobody", "password": "wrong"})
        self.assertEqual(wrong_password.data, unknown_user.data)

    def test_login_with_missing_fields_is_rejected(self):
        response = self.client.post(self.login_url, {"username": "analyst"})
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_inactive_user_cannot_log_in(self):
        self.user.is_active = False
        self.user.save()
        response = self.client.post(self.login_url, {"username": "analyst", "password": self.password})
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_response_never_contains_password(self):
        response = self.client.post(self.login_url, {"username": "analyst", "password": self.password})
        self.assertNotIn(self.password, response.content.decode())

    # --- Access after login and logout ---------------------------------------
    def test_logged_in_user_can_access_resources(self):
        self.client.post(self.login_url, {"username": "analyst", "password": self.password})
        response = self.client.get(self.resources_url)
        self.assertEqual(response.status_code, status.HTTP_200_OK)

    def test_logout_ends_the_session(self):
        self.client.post(self.login_url, {"username": "analyst", "password": self.password})
        response = self.client.post(self.logout_url)
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        after = self.client.get(self.resources_url)
        self.assertIn(after.status_code, (status.HTTP_401_UNAUTHORIZED, status.HTTP_403_FORBIDDEN))

    def test_logout_requires_login(self):
        response = self.client.post(self.logout_url)
        self.assertIn(response.status_code, (status.HTTP_401_UNAUTHORIZED, status.HTTP_403_FORBIDDEN))

    def test_logout_requires_csrf_token_for_browser_sessions(self):
        """Protects against cross-site request forgery."""
        client = APIClient(enforce_csrf_checks=True)
        client.login(username="analyst", password=self.password)
        response = client.post(self.logout_url)
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    # --- Rate limiting -------------------------------------------------------
    def test_repeated_login_attempts_are_rate_limited(self):
        """Blocks password guessing: the 6th attempt in a minute is refused."""
        for _ in range(5):
            response = self.client.post(self.login_url, {"username": "analyst", "password": "guess"})
            self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)
        response = self.client.post(self.login_url, {"username": "analyst", "password": self.password})
        self.assertEqual(response.status_code, status.HTTP_429_TOO_MANY_REQUESTS)
