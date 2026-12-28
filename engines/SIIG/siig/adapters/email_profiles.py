"""Backwards-compatible adapter wrapper delegating to `siig.collectors.email_probe`."""

from siig.collectors.email_probe import EmailProbeCollector

EmailProfilesAdapter = EmailProbeCollector

__all__ = ["EmailProbeCollector", "EmailProfilesAdapter"]
