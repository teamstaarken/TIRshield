"""Automated API specification ingestion, validation, and consolidated endpoint discovery."""

from .graphql_schema import parse_graphql_sdl, parse_introspection_payload
from .openapi import ingest_openapi, load_openapi_spec, parse_openapi_spec
from .proto import load_proto_file, parse_proto_text
from .traffic import build_consolidated_inventory, extract_endpoints_from_js, parse_har_file

__all__ = [
    "build_consolidated_inventory",
    "extract_endpoints_from_js",
    "ingest_openapi",
    "load_openapi_spec",
    "load_proto_file",
    "parse_graphql_sdl",
    "parse_har_file",
    "parse_introspection_payload",
    "parse_openapi_spec",
    "parse_proto_text",
]
