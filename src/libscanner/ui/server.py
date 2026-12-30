"""The HTTP server: Django's threaded server without the development extras."""
import os
import sys

from django.contrib.staticfiles.handlers import StaticFilesHandler
from django.core.exceptions import DisallowedHost, SuspiciousFileOperation
from django.core.servers.basehttp import ThreadedWSGIServer, WSGIRequestHandler
from django.core.wsgi import get_wsgi_application
from django.http import HttpResponseBadRequest, HttpResponseNotFound

from libscanner.ui.middleware import CONTENT_SECURITY_POLICY


class _StaticFiles(StaticFilesHandler):
    """Static files bypass the middleware, so host and headers are handled here."""

    def get_response(self, request):
        try:
            request.get_host()
        except DisallowedHost:
            response = HttpResponseBadRequest()
        else:
            try:
                response = super().get_response(request)
            except SuspiciousFileOperation:  # a path that leads out of the directory
                response = HttpResponseNotFound()
        response["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        response["X-Content-Type-Options"] = "nosniff"
        return response


class _RequestHandler(WSGIRequestHandler):
    """One log line per request, without the query string."""

    def log_request(self, code="-", size="-"):
        path = getattr(self, "path", "-").split("?", 1)[0]
        line = "%s %s %s" % (self.command or "-", path, code)
        sys.stderr.write(line.encode("unicode_escape").decode("ascii") + "\n")

    def log_message(self, format, *args):
        """Drop the other messages: they can quote the whole request line."""


class _Server(ThreadedWSGIServer):
    daemon_threads = True  # an open browser connection must not delay Ctrl+C
    # On Windows this option would let us take over a port that is in use.
    allow_reuse_address = os.name != "nt"


def make_server(host: str, port: int) -> ThreadedWSGIServer:
    """A server that already listens; raises OSError if the port cannot be used."""
    server = _Server((host, port), _RequestHandler)
    server.set_app(_StaticFiles(get_wsgi_application()))
    return server
