"""Fixtures: a fake Keycloak and KeycloakAuth instances wired to it."""

from collections.abc import Callable, Iterator
from typing import Any

import pytest
from support import CLIENT_ID, REALM, SERVER_URL, FakeClock, FakeKeycloak

from keycloak_auth import KeycloakAuth


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def keycloak() -> FakeKeycloak:
    return FakeKeycloak()


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def new_auth(
    monkeypatch: pytest.MonkeyPatch, keycloak: FakeKeycloak, clock: FakeClock
) -> Callable[..., KeycloakAuth]:
    """Builds independent KeycloakAuth instances whose key fetches go to the fake Keycloak."""

    def build(**options: Any) -> KeycloakAuth:
        settings: dict[str, Any] = {
            "server_url": SERVER_URL,
            "client_id": CLIENT_ID,
            "realm_name": REALM,
            "client_secret_key": "secret",
            "use_resource_access": True,
            "singleton": False,
        }
        settings.update(options)
        auth = KeycloakAuth(**settings)
        monkeypatch.setattr(auth.keycloak_client, "certs", keycloak.certs)
        auth._signing_keys.clock = clock
        return auth

    return build


@pytest.fixture
def auth(new_auth: Callable[..., KeycloakAuth]) -> KeycloakAuth:
    return new_auth()


@pytest.fixture
def restore_singleton() -> Iterator[None]:
    saved = KeycloakAuth.__dict__.get("_instance")
    KeycloakAuth._instance = None
    yield
    KeycloakAuth._instance = saved
