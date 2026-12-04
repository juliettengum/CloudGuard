"""
URL configuration for config project.

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/6.1/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path

from web.views import LoginView, rate_limited_login

# The Django admin login page gets the same attempt limit as the other login pages.
admin.site.login = rate_limited_login(admin.site.login)
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""

from django.contrib import admin
from django.urls import include, path

from web.views import LoginView, rate_limited_login

# The Django admin login page gets the same attempt limit as the other login pages.
admin.site.login = rate_limited_login(admin.site.login)

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/", include("resources.urls")),
    path("api/", include("incidents.urls")),
    path("api/", include("audit.urls")),
    path("api/", include("dashboard.urls")),
    path("api/", include("scanning.urls")),
    path("api/auth/", include("accounts.urls")),
    # The browsable API's login page uses CloudGuard's rate-limited login view.
    path("api-auth/login/", LoginView.as_view(template_name="rest_framework/login.html"), name="api-login"),
    path("api-auth/", include("rest_framework.urls")),
    path("", include("web.urls")),
]
