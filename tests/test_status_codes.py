"""401 / 403 / 503 for every way a request can fail authentication or authorization, and never a 500."""

import base64
import json
import time
from collections.abc import Callable
from typing import Any

import pytest
from fastapi import FastAPI, Header
from fastapi.testclient import TestClient
from jwcrypto import jwk
from support import ATTACKER_KEY, CLIENT_ID, KEY_1, KEY_2, FakeKeycloak, bearer, client_for, make_token

from keycloak_auth import KeycloakAuth

NOT_AUTHENTICATED = {"detail": "Not authenticated"}
FORBIDDEN = {"detail": "Forbidden"}
INVALID_TOKEN = 'Bearer error="invalid_token"'


def app_for(auth: KeycloakAuth, roles: list[str] | None = None, match: str = "any") -> TestClient:
    app = FastAPI()

    @app.get("/protected")
    @auth.RolesAllowed(roles or ["reader"], match=match)  # type: ignore[arg-type]
    async def protected(authorization: str | None = Header(default=None)) -> dict[str, str]:
        return {"ok": "yes"}

    return client_for(app)


@pytest.fixture
def client(auth: KeycloakAuth) -> TestClient:
    return app_for(auth)


def b64(data: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def assert_401(response: Any, challenge: str = INVALID_TOKEN) -> None:
    assert response.status_code == 401
    assert response.json() == NOT_AUTHENTICATED
    assert response.headers["WWW-Authenticate"] == challenge


def test_valid_token_with_role(client: TestClient) -> None:
    response = client.get("/protected", headers=bearer(make_token(["reader"])))
    assert response.status_code == 200
    assert response.json() == {"ok": "yes"}


def test_missing_header(client: TestClient) -> None:
    assert_401(client.get("/protected"), challenge="Bearer")


@pytest.mark.parametrize("header", ["Basic dXNlcjpwYXNz", "Token abc", "Bearer", "Bearer ", "bearer"])
def test_wrong_scheme_or_no_credentials(client: TestClient, header: str) -> None:
    assert_401(client.get("/protected", headers={"Authorization": header}), challenge="Bearer")


def test_scheme_is_case_insensitive(client: TestClient) -> None:
    response = client.get("/protected", headers={"Authorization": f"bearer {make_token()}"})
    assert response.status_code == 200


@pytest.mark.parametrize(
    "token",
    [
        "garbage",
        "aaa.bbb.ccc",
        "a.b",
        "a.b.c.d.e",
        "....",
        "eyJhbGciOiJSUzI1NiJ9.e30.",
        f"{b64({'alg': 'RS256', 'kid': 'k1'})}.{b64({'sub': 'x'})}.c2ln",
        '{"payload": "e30", "signatures": []}',
        "Bearer x.y.z",
    ],
)
def test_malformed_tokens(client: TestClient, token: str) -> None:
    assert_401(client.get("/protected", headers={"Authorization": f"Bearer {token}"}))


def test_non_ascii_token(client: TestClient) -> None:
    header = "Bearer \u00e9\u00e9.\u00e9\u00e9.\u00e9\u00e9".encode("latin-1")
    assert_401(client.get("/protected", headers={"Authorization": header}))  # type: ignore[dict-item]


def test_bad_signature(client: TestClient) -> None:
    assert_401(client.get("/protected", headers=bearer(make_token(key=ATTACKER_KEY))))


def test_tampered_payload(client: TestClient) -> None:
    header, _, signature = make_token(["reader"]).split(".")
    forged = b64({"iss": "https://kc.example.com/realms/demo", "exp": int(time.time()) + 300, "typ": "Bearer",
                  "resource_access": {CLIENT_ID: {"roles": ["admin"]}}})
    assert_401(client.get("/protected", headers=bearer(f"{header}.{forged}.{signature}")))


def test_alg_none_is_rejected(client: TestClient) -> None:
    claims = {"iss": "https://kc.example.com/realms/demo", "exp": int(time.time()) + 300, "typ": "Bearer"}
    assert_401(client.get("/protected", headers=bearer(f"{b64({'alg': 'none'})}.{b64(claims)}.")))


def test_hmac_token_is_rejected(client: TestClient) -> None:
    secret = jwk.JWK.generate(kty="oct", size=256, kid="k1")
    assert_401(client.get("/protected", headers=bearer(make_token(key=secret, alg="HS256"))))


def test_expired(client: TestClient) -> None:
    assert_401(client.get("/protected", headers=bearer(make_token(exp=int(time.time()) - 5))))


def test_leeway_accepts_slightly_expired(new_auth: Callable[..., KeycloakAuth]) -> None:
    client = app_for(new_auth(leeway=60))
    assert client.get("/protected", headers=bearer(make_token(exp=int(time.time()) - 5))).status_code == 200


def test_missing_exp(client: TestClient) -> None:
    assert_401(client.get("/protected", headers=bearer(make_token(drop=("exp",)))))


def test_not_yet_valid(client: TestClient) -> None:
    assert_401(client.get("/protected", headers=bearer(make_token(nbf=int(time.time()) + 120))))


def test_wrong_issuer(client: TestClient) -> None:
    assert_401(client.get("/protected", headers=bearer(make_token(iss="https://evil.example.com/realms/demo"))))
    assert_401(client.get("/protected", headers=bearer(make_token(drop=("iss",)))))


def test_issuer_check_can_be_disabled_or_changed(new_auth: Callable[..., KeycloakAuth]) -> None:
    other = make_token(iss="https://public.example.com/realms/demo")
    assert app_for(new_auth(verify_issuer=False)).get("/protected", headers=bearer(other)).status_code == 200
    custom = app_for(new_auth(issuer="https://public.example.com/realms/demo"))
    assert custom.get("/protected", headers=bearer(other)).status_code == 200
    assert custom.get("/protected", headers=bearer(make_token())).status_code == 401


def test_audience(new_auth: Callable[..., KeycloakAuth]) -> None:
    client = app_for(new_auth(audience="api"))
    assert client.get("/protected", headers=bearer(make_token(aud=["account", "api"]))).status_code == 200
    assert client.get("/protected", headers=bearer(make_token(aud="api"))).status_code == 200
    assert_401(client.get("/protected", headers=bearer(make_token(aud="account"))))
    assert_401(client.get("/protected", headers=bearer(make_token())))


def test_only_access_tokens_are_accepted(client: TestClient, new_auth: Callable[..., KeycloakAuth]) -> None:
    id_token = make_token(typ="ID")
    assert_401(client.get("/protected", headers=bearer(id_token)))
    assert app_for(new_auth(token_type=None)).get("/protected", headers=bearer(id_token)).status_code == 200


def test_unknown_key_id(client: TestClient) -> None:
    assert_401(client.get("/protected", headers=bearer(make_token(key=KEY_2))))


@pytest.mark.parametrize(
    "claims",
    [
        {"resource_access": {}},
        {"resource_access": {"other-client": {"roles": ["reader"]}}},
        {"resource_access": {CLIENT_ID: {}}},
        {"resource_access": {CLIENT_ID: {"roles": []}}},
        {"resource_access": {CLIENT_ID: {"roles": "reader"}}},
        {"resource_access": ["reader"]},
    ],
)
def test_valid_token_without_client_roles_is_403(client: TestClient, claims: dict[str, Any]) -> None:
    response = client.get("/protected", headers=bearer(make_token(**claims)))
    assert response.status_code == 403
    assert response.json() == FORBIDDEN
    assert response.headers["WWW-Authenticate"] == 'Bearer error="insufficient_scope"'


def test_absent_resource_access_is_403(client: TestClient) -> None:
    assert client.get("/protected", headers=bearer(make_token(drop=("resource_access",)))).status_code == 403


def test_other_role_is_403(client: TestClient) -> None:
    assert client.get("/protected", headers=bearer(make_token(["writer"]))).status_code == 403


def test_realm_roles(new_auth: Callable[..., KeycloakAuth]) -> None:
    client = app_for(new_auth(use_resource_access=False), roles=["realm-admin"])
    ok = make_token(["reader"], realm_access={"roles": ["realm-admin"]})
    assert client.get("/protected", headers=bearer(ok)).status_code == 200
    client_role_only = make_token(["realm-admin"], realm_access={"roles": []})
    assert client.get("/protected", headers=bearer(client_role_only)).status_code == 403
    assert client.get("/protected", headers=bearer(make_token(drop=("realm_access",)))).status_code == 403


def test_both_role_sources(new_auth: Callable[..., KeycloakAuth]) -> None:
    client = app_for(new_auth(role_source="both"), roles=["realm-admin", "reader"], match="all")
    both = make_token(["reader"], realm_access={"roles": ["realm-admin"]})
    assert client.get("/protected", headers=bearer(both)).status_code == 200
    assert client.get("/protected", headers=bearer(make_token(["reader"]))).status_code == 403


def test_roles_of_another_client(new_auth: Callable[..., KeycloakAuth]) -> None:
    client = app_for(new_auth(role_client_id="frontend"))
    other = make_token(resource_access={"frontend": {"roles": ["reader"]}})
    assert client.get("/protected", headers=bearer(other)).status_code == 200
    assert client.get("/protected", headers=bearer(make_token(["reader"]))).status_code == 403


def test_match_any_and_all(auth: KeycloakAuth) -> None:
    any_client = app_for(auth, roles=["reader", "writer"])
    all_client = app_for(auth, roles=["reader", "writer"], match="all")
    one, both = bearer(make_token(["reader"])), bearer(make_token(["reader", "writer", "extra"]))
    assert any_client.get("/protected", headers=one).status_code == 200
    assert all_client.get("/protected", headers=one).status_code == 403
    assert all_client.get("/protected", headers=both).status_code == 200


def test_custom_error_bodies(new_auth: Callable[..., KeycloakAuth], keycloak: FakeKeycloak) -> None:
    auth = new_auth(
        unauthorized_detail="Please sign in",
        forbidden_detail={"code": "forbidden"},
        unavailable_detail="Try again later",
    )
    client = app_for(auth)
    assert client.get("/protected").json() == {"detail": "Please sign in"}
    assert client.get("/protected", headers=bearer(make_token(["x"]))).json() == {"detail": {"code": "forbidden"}}
    keycloak.fail = True
    other = app_for(new_auth(unavailable_detail="Try again later"))
    assert other.get("/protected", headers=bearer(make_token())).json() == {"detail": "Try again later"}


def test_keycloak_unreachable_is_503(client: TestClient, keycloak: FakeKeycloak) -> None:
    keycloak.fail = True
    response = client.get("/protected", headers=bearer(make_token()))
    assert response.status_code == 503
    assert response.json() == {"detail": "Authentication service unavailable"}


def test_no_usable_keys_is_503(client: TestClient, keycloak: FakeKeycloak) -> None:
    keycloak.keys = [{"kty": "RSA", "use": "enc", "kid": "e1", "n": "AQAB", "e": "AQAB"}, {"kty": "nope"}]
    assert client.get("/protected", headers=bearer(make_token())).status_code == 503


def test_unusable_keys_are_skipped(client: TestClient, keycloak: FakeKeycloak) -> None:
    keycloak.keys = [{"kty": "nope", "kid": "x"}, *keycloak.keys]
    assert client.get("/protected", headers=bearer(make_token())).status_code == 200


@pytest.mark.parametrize(
    "header",
    [
        "Bearer " + "a" * 20000,
        "Bearer " + ".".join(["a" * 10] * 3),
        f"Bearer {b64({'alg': 'RS256', 'kid': 5})}.{b64({'exp': 'soon'})}.c2ln",
        f"Bearer {b64({'alg': 'RS256', 'kid': 'k1', 'crit': ['x']})}.{b64({})}.c2ln",
        f"Bearer {b64(['not', 'an', 'object'])}.{b64({})}.c2ln",
    ],
)
def test_never_500(client: TestClient, header: str) -> None:
    assert client.get("/protected", headers={"Authorization": header}).status_code == 401


def test_claims_that_are_not_an_object(client: TestClient) -> None:
    from jwcrypto import jws

    signed = jws.JWS(b'["a list"]')
    signed.add_signature(KEY_1, alg="RS256", protected={"alg": "RS256", "kid": "k1"})
    assert_401(client.get("/protected", headers=bearer(signed.serialize(compact=True))))
