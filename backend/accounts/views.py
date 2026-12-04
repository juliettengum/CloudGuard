
# Create your views here.
from django.contrib.auth import authenticate, get_user_model, login, logout
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework import status
from rest_framework.throttling import ScopedRateThrottle

from audit.mixins import AuditUserMixin

from .permissions import IsCloudGuardAdmin
from .roles import get_role


class LoginView(APIView):
    permission_classes = [AllowAny]
    # Limit login attempts to slow down password-guessing attacks.
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "login"

    def post(self, request):
        username = request.data.get("username")
        password = request.data.get("password")

        if not username or not password:
            return Response(
                {"error": "Username and password are required."},
                status=status.HTTP_400_BAD_REQUEST
            )

        user = authenticate(
            request,
            username=username,
            password=password
        )

        if user is None:
            return Response(
                {"error": "Invalid username or password."},
                status=status.HTTP_401_UNAUTHORIZED
            )

        login(request, user)

        return Response({
            "message": "Login successful.",
            "username": user.username,
            "role": get_role(user),
        })


class LogoutView(AuditUserMixin, APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        logout(request)
        return Response({"message": "Logout successful."})


class UserListView(APIView):
    """Active users with a CloudGuard role, for assigning tasks (Admins only)."""

    permission_classes = [IsAuthenticated, IsCloudGuardAdmin]

    def get(self, request):
        users = get_user_model().objects.filter(is_active=True).order_by("username")
        return Response([
            {"id": user.id, "username": user.username, "role": role}
            for user in users
            if (role := get_role(user)) is not None
        ])
