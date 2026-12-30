from django.urls import path
from django.views.generic import RedirectView

from libscanner.ui import views

urlpatterns = [
    path("", RedirectView.as_view(pattern_name="laeufe")),
    path("laeufe/", views.laeufe, name="laeufe"),
    path("laeufe/neu/", views.new_run, name="lauf_neu"),
    path("laeufe/bericht/", views.new_report, name="bericht_neu"),
    path("findings/", views.findings, name="findings"),
    path("findings/pruefen/", views.check_now, name="pruefen"),
    path("findings/schliessen/", views.close, name="schliessen"),
    path("verlauf/", views.verlauf, name="verlauf"),
    path("verlauf/aktualisieren/", views.refresh_history, name="verlauf_neu"),
    path("einstellungen/", views.einstellungen, name="einstellungen"),
    path("einstellungen/adresse/", views.save_address, name="adresse"),
    path("einstellungen/produkt/", views.choose_product, name="produkt"),
    path("einstellungen/umgebung/", views.create_environment, name="umgebung_neu"),
    path("einstellungen/umgebung/<int:pk>/", views.change_environment, name="umgebung"),
    path("einstellungen/umgebung/<int:pk>/loeschen/", views.delete_environment,
         name="umgebung_loeschen"),
    path("einstellungen/tag/", views.add_plain_tag, name="tag_neu"),
    path("einstellungen/tag/<int:pk>/loeschen/", views.delete_plain_tag, name="tag_loeschen"),
    path("einstellungen/tags-laden/", views.reload_tags, name="tags_laden"),
    path("vorgang/<int:pk>.json", views.job_state, name="vorgang"),
]
