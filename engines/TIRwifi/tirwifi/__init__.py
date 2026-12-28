"""TIRwifi — Enterprise Wireless Security Assessment & Penetration Testing Tool."""

from .core.version import (
    APP_NAME,
    APP_VERSION,
    BUNDLE_SCHEMA_VERSION,
    DB_SCHEMA_VERSION,
    ENGINE_VERSION,
    PRODUCT_SUBTITLE,
    RELEASE_TYPE,
    REPORT_TEMPLATE_VERSION,
    get_build_identifier,
    get_version_metadata,
)

SCHEMA_VERSION = BUNDLE_SCHEMA_VERSION
__version__ = APP_VERSION

__all__ = [
    "APP_NAME",
    "APP_VERSION",
    "BUNDLE_SCHEMA_VERSION",
    "DB_SCHEMA_VERSION",
    "ENGINE_VERSION",
    "PRODUCT_SUBTITLE",
    "RELEASE_TYPE",
    "REPORT_TEMPLATE_VERSION",
    "SCHEMA_VERSION",
    "__version__",
    "get_build_identifier",
    "get_version_metadata",
]
