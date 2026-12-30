"""The pages. All but the start page are placeholders for now."""
from django.shortcuts import render
from django.views.decorators.http import require_safe


@require_safe
def laeufe(request):
    return render(request, "ui/laeufe.html")


def _placeholder(request, title):
    return render(request, "ui/placeholder.html", {"title": title})


@require_safe
def findings(request):
    return _placeholder(request, "Findings")


@require_safe
def verlauf(request):
    return _placeholder(request, "Verlauf")


@require_safe
def einstellungen(request):
    return _placeholder(request, "Einstellungen")
