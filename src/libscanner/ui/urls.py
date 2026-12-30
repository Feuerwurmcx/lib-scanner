from django.urls import path
from django.views.generic import RedirectView

from libscanner.ui import views

urlpatterns = [
    path("", RedirectView.as_view(pattern_name="laeufe")),
    path("laeufe/", views.laeufe, name="laeufe"),
    path("findings/", views.findings, name="findings"),
    path("verlauf/", views.verlauf, name="verlauf"),
    path("einstellungen/", views.einstellungen, name="einstellungen"),
]
