"""1.x compatibility: construction, the singleton, environment variables, the decode_token test seam, helpers."""

import logging
import time
from collections.abc import Callable
from typing import Any

import pytest
from fastapi import FastAPI, Header
from support import CLIENT_ID, bearer, client_for, make_token

from keycloak_auth import InvalidTokenError, KeycloakAuth
from keycloak_auth.keycloak_auth import KeycloakAuth as KeycloakAuthFromModule

pytestmark = pytest.mark.usefixtures("restore_singleton")


def test_import_paths() -> None:
    assert KeycloakAuth is KeycloakAuthFromModule


def test_positional_1x_constructor() -> None:
    auth = KeycloakAuth("https://kc.example.com/auth", "api", "demo", "secret", True)
    assert (auth.server_url, auth.client_id, auth.realm_name, auth.client_secret_key) == (
        "https://kc.example.com/auth", "api", "demo", "secret")
    assert auth.use_resource_access and auth.role_source == "client" and auth.role_client_id == "api"
    assert auth.issuer == "https://kc.example.com/auth/realms/demo"
    assert auth.keycloak_client.client_id == "api"


def test_singleton_by_default() -> None:
    first = KeycloakAuth(server_url="https://a", client_id="one", realm_name="r")
    second = KeycloakAuth(server_url="https://b", client_id="two", realm_name="r")
    assert first is second is KeycloakAuth.get_instance()
    assert second.client_id == "one"  # as in 1.x, only the first configuration counts


def test_independent_instances() -> None:
    shared = KeycloakAuth(client_id="shared")
    one = KeycloakAuth(client_id="one", singleton=False)
    two = KeycloakAuth(client_id="two", singleton=False)
    assert len({id(shared), id(one), id(two)}) == 3
    assert (shared.client_id, one.client_id, two.client_id) == ("shared", "one", "two")
    assert KeycloakAuth.get_instance() is shared


def test_environment_is_read_at_construction(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEYCLOAK_URL", "https://env.example.com/")
    monkeypatch.setenv("KEYCLOAK_CLIENT_ID", "env-client")
    monkeypatch.setenv("KEYCLOAK_REALM_NAME", "env-realm")
    monkeypatch.setenv("KEYCLOAK_CLIENT_SECRET", "env-secret")
    auth = KeycloakAuth.get_instance()
    assert (auth.server_url, auth.client_id, auth.realm_name, auth.client_secret_key) == (
        "https://env.example.com/", "env-client", "env-realm", "env-secret")
    assert auth.issuer == "https://env.example.com/realms/env-realm"
    explicit = KeycloakAuth(client_id="explicit", singleton=False)
    assert explicit.client_id == "explicit" and explicit.realm_name == "env-realm"


def test_server_url_gets_a_trailing_slash_for_python_keycloak() -> None:
    auth = KeycloakAuth("https://kc.example.com/auth", "api", "demo", singleton=False)
    assert auth.keycloak_client.connection.base_url == "https://kc.example.com/auth/"


def test_replaced_decode_token_is_honoured(auth: KeycloakAuth, monkeypatch: pytest.MonkeyPatch) -> None:
    """Apps tested against 1.x replace keycloak_client.decode_token with a fake; that keeps working."""

    def decode(token: str) -> dict[str, Any]:
        if token == "boom":
            raise ValueError("bad token")
        user = token.removeprefix("fake:")
        return {"sub": user, "resource_access": {CLIENT_ID: {"roles": [user]}}}

    monkeypatch.setattr(auth.keycloak_client, "decode_token", decode)
    app = FastAPI()

    @app.get("/r")
    @auth.RolesAllowed(["reader"])
    async def handler(authorization: str | None = Header(default=None)) -> str:
        return str(auth.current_claims["sub"]) if auth.current_claims else ""

    client = client_for(app)
    assert client.get("/r", headers=bearer("fake:reader")).json() == "reader"
    assert client.get("/r", headers=bearer("fake:other")).status_code == 403
    assert client.get("/r", headers=bearer("boom")).status_code == 401
    assert client.get("/r").status_code == 401


@pytest.mark.anyio
async def test_verify_token_directly(auth: KeycloakAuth) -> None:
    claims = await auth.verify_token(make_token(["reader"]))
    assert claims["sub"] == "user-1" and auth.roles_from(claims) == {"reader"}
    with pytest.raises(InvalidTokenError):
        await auth.verify_token(make_token(exp=int(time.time()) - 1))


def test_get_client_token(auth: KeycloakAuth, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    monkeypatch.setattr(auth.keycloak_client, "token", lambda grant_type: {"access_token": f"t-{grant_type}"})
    assert auth.get_client_token() == "t-client_credentials"

    def fail(grant_type: str) -> None:
        raise ConnectionError("secret details")

    monkeypatch.setattr(auth.keycloak_client, "token", fail)
    assert auth.get_client_token() is None
    assert "secret details" not in caplog.text


def test_state_outside_a_request(auth: KeycloakAuth) -> None:
    assert auth.current_token is None and auth.current_claims is None and auth.current_roles == frozenset()
    assert auth.get_user_info() is None


def test_logs_hold_no_token_and_no_traceback(
    new_auth: Callable[..., KeycloakAuth], caplog: pytest.LogCaptureFixture
) -> None:
    auth = new_auth()
    app = FastAPI()

    @app.get("/p")
    @auth.RolesAllowed(["reader"])
    async def handler() -> str:
        return "ok"

    client = client_for(app)
    expired = make_token(exp=int(time.time()) - 10)
    with caplog.at_level(logging.DEBUG, logger="keycloak_auth"):
        for header in (f"Bearer {expired}", "Bearer garbage-token-value", "Bearer a.b.c"):
            assert client.get("/p", headers={"Authorization": header}).status_code == 401
        assert client.get("/p", headers=bearer(make_token(["other"]))).status_code == 403
    records = [r for r in caplog.records if r.name == "keycloak_auth"]
    assert records and all(r.levelno == logging.DEBUG and r.exc_info is None for r in records)
    assert "JWTExpired" in caplog.text
    for secret in (expired, "garbage-token-value", expired.split(".")[1]):
        assert secret not in caplog.text
