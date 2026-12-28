"""Central Interactive Dashboard & Authenticated M25 Sensor Sync HTTP Server."""

from .server import create_dashboard_server, serve_dashboard

__all__ = ["create_dashboard_server", "serve_dashboard"]
