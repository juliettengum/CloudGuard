from .context import set_user


class AuditUserMixin:
    """Tells the audit trail which user is making an API request.

    Django REST Framework authenticates users inside the view, after the
    middleware runs, so API views pass the authenticated user along here.
    """

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        set_user(request.user)
