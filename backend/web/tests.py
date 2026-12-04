from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse

from accounts.roles import ADMIN, ANALYST
from audit.models import AuditLog

User = get_user_model()
PASSWORD = "Str0ng-Test-Pass!"

PAGES = ["web:dashboard", "web:resources", "web:incidents", "web:tasks", "web:scans"]


class WebPageTests(TestCase):
    """The web frontend: login, pages and access rules."""

    def setUp(self):
        cache.clear()
        self.admin = User.objects.create_user(username="admin-user", password=PASSWORD)
        self.admin.groups.add(Group.objects.get(name=ADMIN))
        self.analyst = User.objects.create_user(username="analyst", password=PASSWORD)
        self.analyst.groups.add(Group.objects.get(name=ANALYST))
        self.no_role = User.objects.create_user(username="newhire", password=PASSWORD)

    def test_pages_require_login(self):
        for name in PAGES + ["web:audit"]:
            response = self.client.get(reverse(name))
            self.assertRedirects(response, f"/login/?next={reverse(name)}", msg_prefix=name)

    def test_home_page_is_the_dashboard(self):
        self.client.force_login(self.analyst)
        response = self.client.get("/")
        self.assertContains(response, "Security dashboard")

    def test_analyst_can_open_every_page_except_audit(self):
        self.client.force_login(self.analyst)
        for name in PAGES:
            self.assertEqual(self.client.get(reverse(name)).status_code, 200, name)
        self.assertEqual(self.client.get(reverse("web:incident-detail", args=[1])).status_code, 200)
        self.assertEqual(self.client.get(reverse("web:audit")).status_code, 403)

    def test_admin_can_open_audit_page(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("web:audit"))
        self.assertContains(response, "Audit log")

    def test_navigation_matches_role(self):
        self.client.force_login(self.analyst)
        self.assertNotContains(self.client.get("/"), 'href="/audit/"')
        self.client.force_login(self.admin)
        self.assertContains(self.client.get("/"), 'href="/audit/"')

    def test_admin_only_controls_are_hidden_from_analysts(self):
        self.client.force_login(self.analyst)
        self.assertNotContains(self.client.get(reverse("web:resources")), "Add resource")
        self.assertNotContains(self.client.get(reverse("web:scans")), 'id="run-scan"')
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(reverse("web:resources")), "Add resource")

    def test_user_without_role_sees_explanation(self):
        self.client.force_login(self.no_role)
        response = self.client.get("/")
        self.assertEqual(response.status_code, 403)
        self.assertContains(response, "does not have a CloudGuard role", status_code=403)

    def test_pages_set_csrf_cookie_for_api_calls(self):
        self.client.force_login(self.analyst)
        response = self.client.get("/")
        self.assertIn("csrftoken", response.cookies)

    def test_static_files_and_favicon(self):
        self.client.force_login(self.analyst)
        self.assertContains(self.client.get("/"), "web/app.js")
        self.assertEqual(self.client.get("/favicon.ico").status_code, 301)


class WebLoginTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = User.objects.create_user(username="analyst", password=PASSWORD)
        self.user.groups.add(Group.objects.get(name=ANALYST))

    def test_login_and_logout(self):
        response = self.client.post(reverse("web:login"), {"username": "analyst", "password": PASSWORD})
        self.assertRedirects(response, "/")
        self.assertTrue(AuditLog.objects.filter(action="login", actor=self.user).exists())
        response = self.client.post(reverse("web:logout"))
        self.assertRedirects(response, "/login/")
        self.assertTrue(AuditLog.objects.filter(action="logout", actor=self.user).exists())

    def test_wrong_password_shows_error_and_is_audited(self):
        response = self.client.post(reverse("web:login"), {"username": "analyst", "password": "wrong"})
        self.assertContains(response, "Please enter a correct username and password")
        self.assertTrue(AuditLog.objects.filter(action="login_failed", actor_username="analyst").exists())

    def test_login_page_is_rate_limited(self):
        for _ in range(5):
            self.client.post(reverse("web:login"), {"username": "analyst", "password": "guess"})
        response = self.client.post(reverse("web:login"), {"username": "analyst", "password": PASSWORD})
        self.assertEqual(response.status_code, 429)
        self.assertContains(response, "Too many login attempts", status_code=429)
        # While blocked, the password is not even checked.
        self.assertEqual(AuditLog.objects.filter(action="login_failed").count(), 5)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_browsable_api_login_is_rate_limited_too(self):
        for _ in range(5):
            self.client.post("/api-auth/login/", {"username": "analyst", "password": "guess"})
        response = self.client.post("/api-auth/login/", {"username": "analyst", "password": PASSWORD})
        self.assertEqual(response.status_code, 429)

    def test_admin_site_login_is_rate_limited_too(self):
        for _ in range(5):
            self.client.post("/admin/login/", {"username": "analyst", "password": "guess"})
        response = self.client.post("/admin/login/", {"username": "analyst", "password": PASSWORD})
        self.assertEqual(response.status_code, 429)

    def test_logged_in_user_skips_login_page(self):
        self.client.force_login(self.user)
        self.assertRedirects(self.client.get(reverse("web:login")), "/")

    def test_login_does_not_redirect_to_other_sites(self):
        response = self.client.post(
            reverse("web:login") + "?next=https://evil.example.com/",
            {"username": "analyst", "password": PASSWORD, "next": "https://evil.example.com/"},
        )
        self.assertRedirects(response, "/")


class UserListAPITests(TestCase):
    def setUp(self):
        self.admin = User.objects.create_user(username="admin-user", password=PASSWORD)
        self.admin.groups.add(Group.objects.get(name=ADMIN))
        self.analyst = User.objects.create_user(username="analyst", password=PASSWORD)
        self.analyst.groups.add(Group.objects.get(name=ANALYST))
        User.objects.create_user(username="newhire", password=PASSWORD)
        User.objects.create_user(username="gone", password=PASSWORD, is_active=False).groups.add(
            Group.objects.get(name=ANALYST))

    def test_admin_sees_assignable_users_only(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("user-list"))
        self.assertEqual(response.json(), [
            {"id": self.admin.id, "username": "admin-user", "role": "Admin"},
            {"id": self.analyst.id, "username": "analyst", "role": "Analyst"},
        ])

    def test_analyst_cannot_list_users(self):
        self.client.force_login(self.analyst)
        self.assertEqual(self.client.get(reverse("user-list")).status_code, 403)


class HealthCheckTests(TestCase):
    def test_health_check_needs_no_login(self):
        response = self.client.get("/health/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})


class SecretHygieneTests(TestCase):
    """The example settings file is public, so it must never contain a real secret key."""

    def test_env_example_has_no_real_secret_key(self):
        from pathlib import Path

        from django.conf import settings

        example = Path(settings.BASE_DIR, ".env.example").read_text(encoding="utf-8")
        for line in example.splitlines():
            if line.startswith("DJANGO_SECRET_KEY="):
                self.assertEqual(line, "DJANGO_SECRET_KEY=replace-me-with-a-generated-key",
                                 "A real secret key was put in .env.example. Move it to .env and generate a new one.")
