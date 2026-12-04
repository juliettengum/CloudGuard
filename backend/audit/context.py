"""Keeps track of the current request so audit entries know who acted and from where."""

from contextvars import ContextVar

_current_request = ContextVar("cloudguard_current_request", default=None)
_current_user = ContextVar("cloudguard_current_user", default=None)


def set_request(request):
    return _current_request.set(request)


def reset_request(token):
    _current_request.reset(token)


def set_user(user):
    """Called by API views after Django REST Framework has authenticated the user."""
    _current_user.set(user)


def get_user():
    user = _current_user.get()
    if user is None:
        request = _current_request.get()
        user = getattr(request, "user", None)
    if user is not None and getattr(user, "is_authenticated", False):
        return user
    return None


def get_ip_address():
    request = _current_request.get()
    if request is None:
        return None
    return request.META.get("REMOTE_ADDR")


class AuditContextMiddleware:
    """Makes the current request available to the audit signal handlers."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        token = set_request(request)
        user_token = _current_user.set(None)
        try:
            return self.get_response(request)
        finally:
            _current_user.reset(user_token)
            reset_request(token)
