from django.contrib.auth.views import LoginView, LogoutView
from django.urls import path

from . import views

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("files/", views.files, name="files"),
    path("files/<int:pk>/", views.file_detail, name="file_detail"),
    path("processes/", views.processes, name="processes"),
    path("events/", views.events, name="events"),
    path("login/", LoginView.as_view(template_name="login.html"), name="login"),
    path("logout/", LogoutView.as_view(), name="logout"),
]
