"""Test helpers: RSA keys, a fake Keycloak JWKS endpoint, a fake clock and a token factory."""

import json
import threading
import time
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
from jwcrypto import jwk, jwt

SERVER_URL = "https://kc.example.com"
REALM = "demo"
CLIENT_ID = "api"
ISSUER = f"{SERVER_URL}/realms/{REALM}"

KEY_1 = jwk.JWK.generate(kty="RSA", size=2048, kid="k1")
KEY_2 = jwk.JWK.generate(kty="RSA", size=2048, kid="k2")
ATTACKER_KEY = jwk.JWK.generate(kty="RSA", size=2048, kid="k1")  # same kid as KEY_1, different key


def public(key: jwk.JWK, **extra: Any) -> dict[str, Any]:
    return {**json.loads(key.export_public()), "alg": "RS256", "use": "sig", **extra}


class FakeKeycloak:
    """Stands in for Keycloak's certs endpoint: counts fetches, can fail or be slow, and records the thread."""

    def __init__(self) -> None:
        self.keys = [public(KEY_1)]
        self.calls = 0
        self.fail = False
        self.delay = 0.0
        self.threads: list[int] = []
        self._lock = threading.Lock()

    def certs(self) -> dict[str, Any]:
        with self._lock:
            self.calls += 1
            self.threads.append(threading.get_ident())
        if self.delay:
            time.sleep(self.delay)
        if self.fail:
            raise ConnectionError("keycloak is down")
        return {"keys": list(self.keys)}


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def make_token(
    roles: list[str] | None = None,
    *,
    key: jwk.JWK = KEY_1,
    alg: str = "RS256",
    header: dict[str, Any] | None = None,
    drop: tuple[str, ...] = (),
    **claims: Any,
) -> str:
    """A signed access token like Keycloak's, with client roles `roles` (default ["reader"]) for CLIENT_ID."""
    now = int(time.time())
    body: dict[str, Any] = {
        "iss": ISSUER,
        "sub": "user-1",
        "typ": "Bearer",
        "azp": CLIENT_ID,
        "iat": now,
        "exp": now + 300,
        "preferred_username": "alice",
        "realm_access": {"roles": ["offline_access"]},
        "resource_access": {CLIENT_ID: {"roles": ["reader"] if roles is None else roles}},
    }
    body.update(claims)
    for name in drop:
        body.pop(name, None)
    token = jwt.JWT(header=header or {"alg": alg, "kid": key.get("kid"), "typ": "JWT"}, claims=body)
    token.make_signed_token(key)
    return str(token.serialize())


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def client_for(app: FastAPI) -> TestClient:
    return TestClient(app, raise_server_exceptions=False)
