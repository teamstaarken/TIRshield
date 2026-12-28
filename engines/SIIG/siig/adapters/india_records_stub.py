"""Backwards-compatible re-export from `siig.collectors.india_records`."""

from siig.collectors.india_records import (
    PLANNED_SOURCES,
    CallerIdKycProvider,
    IndiaRecordProvider,
    IndiaRecordsCollector,
    IndiaRecordsStubAdapter,
    build_manual_dork_links,
    build_manual_dorks,
    build_manual_portal_links,
    build_manual_social_links,
)

__all__ = [
    "CallerIdKycProvider",
    "IndiaRecordProvider",
    "IndiaRecordsCollector",
    "IndiaRecordsStubAdapter",
    "PLANNED_SOURCES",
    "build_manual_dork_links",
    "build_manual_dorks",
    "build_manual_portal_links",
    "build_manual_social_links",
]
