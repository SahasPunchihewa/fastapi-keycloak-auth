"""The realm signing keys: cached with a TTL, refetched on rotation, fetched off the event loop, one at a time."""

import asyncio
import threading
from collections.abc import Callable

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from support import KEY_1, KEY_2, FakeClock, FakeKeycloak, bearer, client_for, make_token, public

from keycloak_auth import KeycloakAuth

try:
    import httpx2 as httpx
except ImportError:  # older starlette test setups
    import httpx  # type: ignore[no-redef]


def app_for(auth: KeycloakAuth) -> FastAPI:
    app = FastAPI()

    @app.get("/protected")
    @auth.RolesAllowed(["reader"])
    async def protected() -> dict[str, str]:
        return {"ok": "yes"}

    return app


@pytest.fixture
def client(auth: KeycloakAuth) -> TestClient:
    return client_for(app_for(auth))


def test_keys_are_cached_for_the_ttl(client: TestClient, keycloak: FakeKeycloak, clock: FakeClock) -> None:
    for _ in range(3):
        assert client.get("/protected", headers=bearer(make_token())).status_code == 200
    assert keycloak.calls == 1
    clock.now += 599
    assert client.get("/protected", headers=bearer(make_token())).status_code == 200
    assert keycloak.calls == 1
    clock.now += 2
    assert client.get("/protected", headers=bearer(make_token())).status_code == 200
    assert keycloak.calls == 2


def test_ttl_is_configurable(new_auth: Callable[..., KeycloakAuth], keycloak: FakeKeycloak, clock: FakeClock) -> None:
    client = client_for(app_for(new_auth(key_cache_ttl=30)))
    client.get("/protected", headers=bearer(make_token()))
    clock.now += 31
    client.get("/protected", headers=bearer(make_token()))
    assert keycloak.calls == 2


def test_rotation_refetches_immediately(client: TestClient, keycloak: FakeKeycloak, clock: FakeClock) -> None:
    assert client.get("/protected", headers=bearer(make_token())).status_code == 200
    keycloak.keys = [public(KEY_1), public(KEY_2)]  # Keycloak rotated to a new key
    clock.now += 60  # well inside the TTL
    assert client.get("/protected", headers=bearer(make_token(key=KEY_2))).status_code == 200
    assert keycloak.calls == 2
    assert client.get("/protected", headers=bearer(make_token(key=KEY_2))).status_code == 200
    assert keycloak.calls == 2


def test_unknown_key_ids_cannot_hammer_keycloak(client: TestClient, keycloak: FakeKeycloak, clock: FakeClock) -> None:
    client.get("/protected", headers=bearer(make_token()))
    clock.now += 60
    for _ in range(5):  # one refetch, then the fresh keys are reused for 10 seconds
        assert client.get("/protected", headers=bearer(make_token(key=KEY_2))).status_code == 401
    assert keycloak.calls == 2
    clock.now += 11
    assert client.get("/protected", headers=bearer(make_token(key=KEY_2))).status_code == 401
    assert keycloak.calls == 3


@pytest.mark.anyio
async def test_concurrent_rotation_fetches_once(auth: KeycloakAuth, keycloak: FakeKeycloak, clock: FakeClock) -> None:
    transport = httpx.ASGITransport(app=app_for(auth))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        assert (await client.get("/protected", headers=bearer(make_token()))).status_code == 200
        keycloak.keys = [public(KEY_1), public(KEY_2)]
        keycloak.delay = 0.2
        clock.now += 60
        token = make_token(key=KEY_2)
        responses = await asyncio.gather(*(client.get("/protected", headers=bearer(token)) for _ in range(10)))
    assert [r.status_code for r in responses] == [200] * 10
    assert keycloak.calls == 2


@pytest.mark.anyio
async def test_concurrent_cold_start_fetches_once(auth: KeycloakAuth, keycloak: FakeKeycloak) -> None:
    keycloak.delay = 0.2
    transport = httpx.ASGITransport(app=app_for(auth))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        token = make_token()
        responses = await asyncio.gather(*(client.get("/protected", headers=bearer(token)) for _ in range(10)))
    assert [r.status_code for r in responses] == [200] * 10
    assert keycloak.calls == 1


@pytest.mark.anyio
async def test_keys_are_fetched_off_the_event_loop(auth: KeycloakAuth, keycloak: FakeKeycloak) -> None:
    transport = httpx.ASGITransport(app=app_for(auth))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        assert (await client.get("/protected", headers=bearer(make_token()))).status_code == 200
    assert keycloak.threads and threading.get_ident() not in keycloak.threads


def test_unreachable_keycloak_is_503_and_retried_later(
    client: TestClient, keycloak: FakeKeycloak, clock: FakeClock
) -> None:
    keycloak.fail = True
    assert client.get("/protected", headers=bearer(make_token())).status_code == 503
    assert client.get("/protected", headers=bearer(make_token())).status_code == 503
    assert keycloak.calls == 1  # no retry storm while it is down
    keycloak.fail = False
    clock.now += 11
    assert client.get("/protected", headers=bearer(make_token())).status_code == 200
    assert keycloak.calls == 2


def test_known_keys_keep_working_during_an_outage(client: TestClient, keycloak: FakeKeycloak, clock: FakeClock) -> None:
    assert client.get("/protected", headers=bearer(make_token())).status_code == 200
    keycloak.fail = True
    clock.now += 601  # the cache expired, the refetch fails: keep using the keys we have
    assert client.get("/protected", headers=bearer(make_token())).status_code == 200
    assert client.get("/protected", headers=bearer(make_token())).status_code == 200
    assert keycloak.calls == 2
    # a token from a key we do not know cannot be verified while Keycloak is down
    clock.now += 11
    assert client.get("/protected", headers=bearer(make_token(key=KEY_2))).status_code == 503
