"""Web pages for CloudGuard.

Each page is a lightweight HTML shell. The data is loaded in the browser from
the CloudGuard REST API, so the pages use exactly the same permissions and
validation rules as the API.
"""

from django.conf import settings
from django.contrib.auth import views as auth_views
from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.core.exceptions import PermissionDenied
from django.db import connection
from django.http import HttpResponse, JsonResponse
from django.forms.utils import ErrorDict
from django.shortcuts import render
from django.views.decorators.csrf import ensure_csrf_cookie

from accounts.roles import ADMIN, get_role


def cloudguard_page(template, admin_only=False):
    """Create a view that requires login and a CloudGuard role."""

    @login_required
    @ensure_csrf_cookie
    def view(request, **kwargs):
        role = get_role(request.user)
        if role is None:
            return render(request, "web/no_role.html", status=403)
        if admin_only and role != ADMIN:
            raise PermissionDenied
        return render(request, template, {"role": role, **kwargs})

    return view


dashboard = cloudguard_page("web/dashboard.html")
resources = cloudguard_page("web/resources.html")
incidents = cloudguard_page("web/incidents.html")
incident_detail = cloudguard_page("web/incident_detail.html")
tasks = cloudguard_page("web/tasks.html")
scans = cloudguard_page("web/scans.html")
audit = cloudguard_page("web/audit.html", admin_only=True)


class LoginView(auth_views.LoginView):
    """Login page, limited to the same number of attempts as the login API."""

    template_name = "registration/login.html"
    redirect_authenticated_user = True

    def post(self, request, *args, **kwargs):
        limiter = LoginRateLimiter(request)
        if limiter.is_blocked():
            # Do not check the password at all while blocked.
            form = self.get_form()
            form._errors = ErrorDict()
            form.cleaned_data = {}
            form.add_error(None, "Too many login attempts. Please wait a minute and try again.")
            return self.render_to_response(self.get_context_data(form=form), status=429)
        limiter.record_attempt()
        return super().post(request, *args, **kwargs)


class LoginRateLimiter:
    """Counts login attempts per IP address, using the same rate as the login API."""

    def __init__(self, request):
        rate = settings.REST_FRAMEWORK["DEFAULT_THROTTLE_RATES"]["login"]
        count, period = rate.split("/")
        self.limit = int(count)
        self.seconds = {"s": 1, "m": 60, "h": 3600, "d": 86400}[period[0]]
        self.key = f"web-login-attempts:{request.META.get('REMOTE_ADDR', '')}"

    def is_blocked(self):
        return cache.get(self.key, 0) >= self.limit

    def record_attempt(self):
        if cache.add(self.key, 1, self.seconds):
            return
        try:
            cache.incr(self.key)
        except ValueError:
            cache.set(self.key, 1, self.seconds)


def health(request):
    """Used by AWS to check that CloudGuard is running and can reach its database."""
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
    except Exception:
        return JsonResponse({"status": "error"}, status=503)
    return JsonResponse({"status": "ok"})


def rate_limited_login(login_view):
    """Wrap another login page (such as the Django admin's) with the same attempt limit."""

    def view(request, *args, **kwargs):
        if request.method == "POST":
            limiter = LoginRateLimiter(request)
            if limiter.is_blocked():
                return HttpResponse(
                    "Too many login attempts. Please wait a minute and try again.",
                    status=429,
                    content_type="text/plain",
                )
            limiter.record_attempt()
        return login_view(request, *args, **kwargs)

    return view
