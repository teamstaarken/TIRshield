import json
from pathlib import Path

import httpx
import yaml
from typer.testing import CliRunner

from tirweb.cli import app
from tirweb.discovery import (
    build_consolidated_inventory,
    extract_endpoints_from_js,
    ingest_openapi,
    parse_graphql_sdl,
    parse_har_file,
    parse_introspection_payload,
    parse_openapi_spec,
)
from tirweb.models import AuthContext
from tirweb.probes import ScanContext

runner = CliRunner()


class TestOpenAPIIngestion:
    def test_parses_openapi_3_with_refs_and_validates_issues(self) -> None:
        spec = {
            "openapi": "3.0.3",
            "info": {"title": "FinAPI", "version": "1.2.0"},
            "servers": [{"url": "http://api.example.in/v1"}],
            "components": {
                "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}},
                "schemas": {
                    "OrderInput": {
                        "type": "object",
                        "required": ["amount"],
                        "properties": {"amount": {"type": "number"}, "note": {"type": "string"}},
                    }
                },
            },
            "paths": {
                "/orders/{orderId}": {
                    "get": {
                        "summary": "Get order",
                        "security": [{"bearerAuth": []}],
                        "parameters": [
                            {"name": "orderId", "in": "path", "required": True, "schema": {"type": "string"}},
                            {"name": "expand", "in": "query"},
                        ],
                        "responses": {"200": {"description": "OK"}},
                    },
                    "post": {
                        "deprecated": True,
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/OrderInput"}
                                }
                            }
                        },
                        "responses": {"201": {"description": "Created"}},
                    },
                },
                "/orders/{id}": {
                    "get": {
                        "security": [{"bearerAuth": []}],
                        "responses": {"200": {"description": "Dup"}},
                    }
                },
            },
        }

        endpoints, schemes, issues, servers = parse_openapi_spec(spec, target="https://api.example.in")
        assert "bearerAuth" in schemes
        assert servers == ["http://api.example.in/v1"]
        assert len(endpoints) == 3

        post_ep = next(e for e in endpoints if e.method == "POST")
        assert post_ep.deprecated is True
        assert "amount" in post_ep.request_body_fields
        assert post_ep.required_body_fields == ["amount"]

        issue_codes = {i.code for i in issues}
        assert "SPEC_CLEARTEXT_SERVER" in issue_codes
        assert "SPEC_DEPRECATED_OPERATION" in issue_codes
        assert "SPEC_UNAUTHENTICATED_OP" in issue_codes
        assert "SPEC_DUPLICATE_PATH" in issue_codes
        assert "SPEC_INCOMPLETE_PARAM" in issue_codes
        assert "SPEC_UNDECLARED_PATH_PARAM" in issue_codes

    def test_parses_swagger_2_spec(self) -> None:
        swagger2 = {
            "swagger": "2.0",
            "info": {"title": "LegacyAPI", "version": "2.0"},
            "host": "api.legacy.in",
            "basePath": "/v2",
            "schemes": ["https"],
            "securityDefinitions": {"apiKey": {"type": "apiKey", "in": "header", "name": "X-API-Key"}},
            "security": [{"apiKey": []}],
            "paths": {
                "/users": {
                    "get": {
                        "responses": {
                            "200": {
                                "description": "OK",
                                "schema": {
                                    "type": "object",
                                    "properties": {"id": {"type": "integer"}, "email": {"type": "string"}},
                                },
                            }
                        }
                    }
                }
            },
        }

        endpoints, schemes, issues, servers = parse_openapi_spec(swagger2)
        assert "apiKey" in schemes
        assert servers == ["https://api.legacy.in/v2"]
        assert endpoints[0].path == "/v2/users"
        assert endpoints[0].auth_required is True
        assert set(endpoints[0].response_fields) == {"id", "email"}
        assert issues == []

    async def test_ingest_openapi_authenticated_remote_url(self, monkeypatch) -> None:
        spec_yaml = yaml.safe_dump(
            {
                "openapi": "3.1.0",
                "info": {"title": "Private", "version": "1.0"},
                "paths": {"/v1/health": {"get": {"responses": {"200": {"description": "OK"}}}}},
            }
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if request.headers.get("Authorization") == "Bearer spec-tok":
                return httpx.Response(200, text=spec_yaml)
            return httpx.Response(401)

        transport = httpx.MockTransport(handler)
        orig = httpx.AsyncClient

        class MockClient(orig):
            def __init__(self, *args, **kwargs):
                kwargs["transport"] = transport
                super().__init__(*args, **kwargs)

        monkeypatch.setattr("tirweb.probes.httpx.AsyncClient", MockClient)
        ctx = ScanContext(primary_auth=AuthContext(bearer_token="spec-tok"))
        eps, _, _, _ = await ingest_openapi("https://api.example.in/openapi.yaml", ctx=ctx)
        assert len(eps) == 1
        assert eps[0].path == "/v1/health"


class TestGraphQLHarAndJsDiscovery:
    def test_parses_graphql_sdl_and_flags_sensitive_fields(self) -> None:
        sdl = """
        type Query {
          user(id: ID!): User
          legacyReport: String @deprecated(reason: "old")
        }
        type Mutation {
          updateRole(userId: ID!, role: String!): User
        }
        type User {
          id: ID!
          email: String
          passwordHash: String
        }
        """
        eps, meta, issues = parse_graphql_sdl(sdl)
        assert meta["queries"] == ["user", "legacyReport"]
        assert meta["mutations"] == ["updateRole"]
        assert "User.passwordHash" in meta["sensitive_fields"]
        assert any(i.code == "GRAPHQL_SENSITIVE_SCHEMA_FIELDS" for i in issues)
        assert len(eps) == 3

    def test_parses_graphql_introspection_json(self) -> None:
        payload = {
            "data": {
                "__schema": {
                    "queryType": {"name": "Query"},
                    "mutationType": None,
                    "subscriptionType": None,
                    "types": [
                        {
                            "name": "Query",
                            "fields": [
                                {"name": "profile", "isDeprecated": False, "args": []},
                            ],
                        }
                    ],
                }
            }
        }
        eps, meta, _ = parse_introspection_payload(payload)
        assert meta["queries"] == ["profile"]
        assert eps[0].path == "/graphql#query:profile"

    def test_extracts_js_routes_and_parses_har(self, tmp_path: Path) -> None:
        js_code = 'const a = "/api/v1/orders"; fetch("/api/v1/profile"); axios.post("/graphql");'
        routes = extract_endpoints_from_js(js_code)
        assert routes == ["/api/v1/orders", "/api/v1/profile", "/graphql"]

        har_path = tmp_path / "sample.har"
        har_path.write_text(
            json.dumps(
                {
                    "log": {
                        "entries": [
                            {
                                "request": {
                                    "method": "POST",
                                    "url": "https://api.example.in/api/v1/orders?dry=1",
                                    "headers": [{"name": "Authorization", "value": "Bearer secret"}],
                                    "postData": {"text": '{"item_id": 10, "qty": 2}'},
                                },
                                "response": {
                                    "content": {
                                        "mimeType": "application/json",
                                        "text": '{"order_id": 99}',
                                    }
                                },
                            }
                        ]
                    }
                }
            ),
            encoding="utf-8",
        )
        har_eps = parse_har_file(har_path, target_origin="https://api.example.in")
        assert len(har_eps) == 1
        assert har_eps[0].method == "POST"
        assert har_eps[0].auth_required is True
        assert "item_id" in har_eps[0].request_body_fields
        assert "order_id" in har_eps[0].response_fields

    async def test_consolidated_inventory_deduplicates_sources(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        spec_file = tmp_path / "api.json"
        spec_file.write_text(
            json.dumps(
                {
                    "openapi": "3.0.0",
                    "info": {"title": "Shop", "version": "1.0"},
                    "paths": {"/api/v1/orders": {"get": {"responses": {"200": {"description": "ok"}}}}},
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setattr(
            "tirweb.probes.httpx.AsyncClient",
            lambda *a, **kw: httpx.AsyncClient(
                transport=httpx.MockTransport(lambda req: httpx.Response(404)),
                **{k: v for k, v in kw.items() if k != "transport"},
            ),
        )
        ctx = ScanContext(
            primary_auth=AuthContext(),
            spec_sources=[str(spec_file)],
            probe_endpoints=["/api/v1/orders", "/api/v1/users"],
        )
        inv = await build_consolidated_inventory("https://api.example.in", ctx, probe_common_specs=False)
        paths = [(e.method, e.path) for e in inv.endpoints]
        assert paths.count(("GET", "/api/v1/orders")) == 1
        assert ("GET", "/api/v1/users") in paths

    def test_cli_discover_exports_inventory_json(self, tmp_path: Path, monkeypatch) -> None:
        spec_file = tmp_path / "openapi.yaml"
        spec_file.write_text(
            yaml.safe_dump(
                {
                    "openapi": "3.0.1",
                    "info": {"title": "Demo", "version": "1.0"},
                    "paths": {"/v1/items": {"get": {"responses": {"200": {"description": "OK"}}}}},
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setattr(
            "tirweb.probes.httpx.AsyncClient",
            lambda *a, **kw: httpx.AsyncClient(
                transport=httpx.MockTransport(lambda req: httpx.Response(404)),
                **{k: v for k, v in kw.items() if k != "transport"},
            ),
        )
        out_inv = tmp_path / "inventory.json"
        res = runner.invoke(
            app,
            [
                "discover",
                "--target",
                "https://api.example.in",
                "--spec",
                str(spec_file),
                "--out",
                str(out_inv),
            ],
        )
        assert res.exit_code == 0
        assert out_inv.exists()
        saved = json.loads(out_inv.read_text(encoding="utf-8"))
        assert saved["endpoints"][0]["path"] == "/v1/items"
