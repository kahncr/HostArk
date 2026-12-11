"""Tests for official WHM API 1 client, root/reseller ACL detection, and strict TLS."""

from __future__ import annotations

import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
import pytest
import trustme

from app.api.errors import (
    ValidationError,
    WHMAuthenticationError,
    WHMPermissionError,
    WHMTLSVerificationError,
)
from app.api.whm_client import WHMClient
from app.models import ServerConfig


def test_whm_client_root_vs_reseller_privileges_and_auth_header() -> None:
    seen_headers: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(request.headers.get("Authorization", ""))
        path = request.url.path
        if path.endswith("/json-api/myprivs"):
            return httpx.Response(
                200,
                json={
                    "data": {
                        "privs": {
                            "all": 0,
                            "list-accts": 1,
                            "cpanel-api": 1,
                            "create-user-session": 0,
                        }
                    },
                    "metadata": {"result": 1, "reason": "OK", "version": 1},
                },
            )
        if path.endswith("/json-api/version"):
            return httpx.Response(200, json={"data": {"version": "11.124.0.10"}, "metadata": {"result": 1}})
        if path.endswith("/json-api/gethostname"):
            return httpx.Response(200, json={"data": {"hostname": "reseller.example.com"}, "metadata": {"result": 1}})
        return httpx.Response(404)

    srv = ServerConfig(id=1, name="Reseller", host="reseller.example.com", username="reseller1")
    with WHMClient(srv, "TOKEN_ABC_123456", transport=httpx.MockTransport(handler)) as client:
        privs = client.get_privileges()
        assert privs.is_root is False
        assert privs.role_label == "Reseller"
        assert privs.can_list_accounts is True
        assert privs.can_run_cpanel_api is True
        assert privs.can_create_user_session is False
        assert any("create-user-session" in acl for acl in privs.missing_required_acls)
        assert privs.whm_version == "11.124.0.10"

    assert all(h == "whm reseller1:TOKEN_ABC_123456" for h in seen_headers)


def test_whm_client_listaccts_uapi_and_auth_errors() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        params = dict(request.url.params)
        if path.endswith("/json-api/listaccts"):
            return httpx.Response(
                200,
                json={
                    "data": {
                        "acct": [
                            {
                                "domain": "alpha.com",
                                "user": "alphauser",
                                "diskused": "180M",
                                "disklimit": "1000M",
                                "owner": "root",
                                "partition": "home",
                                "suspended": 0,
                            },
                            {
                                "domain": "../evil.com",  # must be rejected by validator
                                "user": "evil",
                            },
                        ]
                    },
                    "metadata": {"result": 1, "reason": "OK"},
                },
            )
        if path.endswith("/json-api/cpanel") and params.get("cpanel_jsonapi_module") == "Mysql":
            assert params.get("cpanel_jsonapi_apiversion") == "3"
            assert params.get("cpanel_jsonapi_func") == "list_databases"
            return httpx.Response(
                200,
                json={
                    "result": {
                        "status": 1,
                        "data": [{"database": "alphauser_wp"}, {"database": "alphauser_shop"}],
                    }
                },
            )
        if path.endswith("/json-api/myprivs"):
            return httpx.Response(403, json={"metadata": {"result": 0, "reason": "Access denied: invalid token"}})
        return httpx.Response(404)

    srv = ServerConfig(id=1, name="Root", host="whm.example.com", username="root")
    with WHMClient(srv, "TOKEN_XYZ_999999", transport=httpx.MockTransport(handler)) as client:
        sites = client.list_accounts()
        assert len(sites) == 1
        assert sites[0].domain == "alpha.com"
        assert sites[0].username == "alphauser"
        assert sites[0].disk_used_mb == 180.0

        dbs = client.list_account_databases("alphauser")
        assert dbs == ["alphauser_shop", "alphauser_wp"]

        with pytest.raises(WHMAuthenticationError):
            client.get_privileges()

        # Guard: delete_temp_archive must refuse non-temp names before making any API call
        with pytest.raises(ValidationError):
            client.delete_temp_archive("alphauser", "public_html")


def test_whm_client_enforces_strict_tls_against_real_https_server(tmp_path: Path) -> None:
    """Verify untrusted TLS certs are strictly rejected and trusted CA certs succeed."""
    ca = trustme.CA()
    server_cert = ca.issue_cert("127.0.0.1")

    ca_pem = tmp_path / "ca.pem"
    ca.cert_pem.write_to_path(ca_pem)

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = json.dumps(
                {"data": {"privs": {"all": 1}}, "metadata": {"result": 1, "reason": "OK"}}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_cert.configure_cert(ssl_ctx)
    httpd.socket = ssl_ctx.wrap_socket(httpd.socket, server_side=True)

    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        # 1) Without trusting the self-signed CA, TLS verification MUST FAIL
        untrusted_srv = ServerConfig(id=1, name="TLS Test", host="127.0.0.1", whm_port=port, username="root")
        with WHMClient(untrusted_srv, "TOKEN_TLS_TEST", timeout=5.0) as client:
            with pytest.raises(WHMTLSVerificationError):
                client.call_whm("myprivs")

        # 2) With the trusted CA bundle provided, TLS verification MUST SUCCEED
        trusted_srv = ServerConfig(
            id=1,
            name="TLS Test",
            host="127.0.0.1",
            whm_port=port,
            username="root",
            ca_bundle_path=str(ca_pem),
        )
        with WHMClient(trusted_srv, "TOKEN_TLS_TEST", timeout=5.0) as client:
            privs = client.get_privileges()
            assert privs.is_root is True
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_whm_permission_error_reported_clearly() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"metadata": {"result": 0, "reason": "Permission denied: missing ACL list-accts"}},
        )

    srv = ServerConfig(id=1, name="Limited", host="whm.example.com", username="reseller2")
    with WHMClient(srv, "TOKEN_LIMITED", transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(WHMPermissionError) as exc_info:
            client.list_accounts()
        assert "list-accts" in str(exc_info.value)


def test_whm_myprivs_official_privileges_list_response() -> None:
    """Official WHM API 1 (including WHM 134) returns data.privileges as a 1-element list of dicts."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/json-api/myprivs"):
            return httpx.Response(
                200,
                json={
                    "data": {
                        "privileges": [
                            {
                                "all": 0,
                                "list-accts": 1,
                                "cpanel-api": 1,
                                "create-user-session": 1,
                                "mysql-info": 1,
                            }
                        ]
                    },
                    "metadata": {"command": "myprivs", "result": 1, "reason": "OK", "version": 1},
                },
            )
        if request.url.path.endswith("/json-api/version"):
            return httpx.Response(200, json={"data": {"version": "11.134.0.78"}, "metadata": {"result": 1}})
        if request.url.path.endswith("/json-api/gethostname"):
            return httpx.Response(200, json={"data": {"hostname": "whm.example.com"}, "metadata": {"result": 1}})
        return httpx.Response(404)

    srv = ServerConfig(id=1, name="Reseller134", host="whm.example.com", username="reseller_demo")
    with WHMClient(srv, "TOKEN_134_TEST", transport=httpx.MockTransport(handler)) as client:
        privs = client.get_privileges()
        assert privs.is_root is False
        assert privs.role_label == "Reseller"
        assert privs.can_list_accounts is True
        assert privs.can_run_cpanel_api is True
        assert privs.can_create_user_session is True
        assert privs.can_query_mysql_info is True
        assert privs.missing_required_acls == []


