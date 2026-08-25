from django.urls import path

from . import views

urlpatterns = [
    path("login/", views.login_view, name="login"),
    path("logout/", views.logout_view, name="logout"),

    path("", views.dashboard, name="dashboard"),
    path("api/overview/", views.api_overview, name="api_overview"),

    path("devices/", views.devices_view, name="devices"),
    path("devices/<str:device_id>/action/", views.device_action, name="device_action"),

    path("sessions/", views.sessions_view, name="sessions"),
    path("sessions/<str:jti>/revoke/", views.session_revoke, name="session_revoke"),
    path("sessions/revoke-user/", views.session_revoke_user, name="session_revoke_user"),
    path("sessions/sweep/", views.run_verification_sweep, name="run_verification_sweep"),

    path("network/", views.network_view, name="network"),
    path("api/network/<str:device_id>/history/", views.network_history_api, name="network_history_api"),

    path("risk/", views.risk_view, name="risk"),
    path("api/risk/<str:subject>/history/", views.risk_history_api, name="risk_history_api"),

    path("activity/", views.activity_view, name="activity"),

    path("policies/", views.policies_view, name="policies"),
    path("policies/<str:resource_name>/update/", views.policy_update, name="policy_update"),

    path("simulations/", views.simulations_view, name="simulations"),
    path("simulations/<str:kind>/run/", views.simulation_run, name="simulation_run"),

    path("config/", views.config_view, name="config"),
]
