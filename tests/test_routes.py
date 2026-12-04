"""Route integration: decorator and dependency styles, sync and async handlers, per-request state, OpenAPI."""

import asyncio
import threading
from collections.abc import Awaitable, Callable
from functools import wraps
from typing import Any, ParamSpec, TypeVar

import pytest
from fastapi import Depends, FastAPI, Header, Query
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel
from support import bearer, client_for, make_token

from keycloak_auth import Claims, KeycloakAuth

try:
    import httpx2 as httpx
except ImportError:  # older starlette test setups
    import httpx  # type: ignore[no-redef]

P = ParamSpec("P")
R = TypeVar("R")


def blocking(func: Callable[P, R]) -> Callable[P, Awaitable[R]]:
    """devops-core-api's decorator: run a plain handler in the threadpool, below @auth.RolesAllowed."""

    @wraps(func)
    async def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        return await run_in_threadpool(func, *args, **kwargs)

    return wrapper


def test_devops_core_api_usage_pattern(auth: KeycloakAuth) -> None:
    """A 1.x route as devops-core-api writes them: `authorization` header parameter, @blocking, other params."""
    app = FastAPI()

    def get_db() -> str:
        return "db-session"

    @app.get("/items/{item_id}")
    @auth.RolesAllowed(["reader", "admin"])
    @blocking
    def get_item(
        item_id: int,
        limit: int = Query(10, ge=1),
        db: str = Depends(get_db),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return {"item_id": item_id, "limit": limit, "db": db, "authorization": authorization,
                "thread": threading.current_thread().name, "sub": auth.current_claims["sub"] if auth.current_claims else None}

    client = client_for(app)
    token = make_token(["reader"])
    response = client.get("/items/7?limit=3", headers=bearer(token))
    assert response.status_code == 200
    body = response.json()
    assert body["item_id"] == 7 and body["limit"] == 3 and body["db"] == "db-session"
    assert body["authorization"] == f"Bearer {token}"  # 1.x swallowed this argument; it is now passed through
    assert body["sub"] == "user-1"
    assert client.get("/items/7", headers=bearer(make_token(["other"]))).status_code == 403
    assert client.get("/items/7").status_code == 401
    assert client.get("/items/7?limit=0", headers=bearer(token)).status_code == 422


def test_async_route(auth: KeycloakAuth) -> None:
    app = FastAPI()

    @app.get("/a")
    @auth.RolesAllowed(["reader"])
    async def handler(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        return {"token": auth.current_token, "roles": sorted(auth.current_roles)}

    token = make_token(["reader", "x"])
    assert client_for(app).get("/a", headers=bearer(token)).json() == {"token": token, "roles": ["reader", "x"]}


def test_sync_route_runs_in_the_threadpool(auth: KeycloakAuth) -> None:
    app = FastAPI()
    seen: dict[str, Any] = {}

    @app.get("/s")
    @auth.RolesAllowed(["reader"])
    def handler(q: str = "x") -> dict[str, Any]:
        seen["thread"] = threading.current_thread()
        return {"q": q, "sub": auth.current_claims["sub"] if auth.current_claims else None}

    response = client_for(app).get("/s?q=hi", headers=bearer(make_token()))
    assert response.json() == {"q": "hi", "sub": "user-1"}
    assert seen["thread"] is not threading.main_thread()


def test_route_without_authorization_parameter(auth: KeycloakAuth) -> None:
    app = FastAPI()

    @app.get("/n")
    @auth.RolesAllowed("reader")
    async def handler() -> str:
        return "ok"

    client = client_for(app)
    assert client.get("/n", headers=bearer(make_token())).json() == "ok"
    assert client.get("/n").status_code == 401


def test_body_and_response_model(auth: KeycloakAuth) -> None:
    class Item(BaseModel):
        name: str

    app = FastAPI()

    @app.post("/items")
    @auth.RolesAllowed(["reader"])
    async def create(item: Item) -> Item:
        return item

    client = client_for(app)
    assert client.post("/items", json={"name": "n"}, headers=bearer(make_token())).json() == {"name": "n"}
    assert client.post("/items", json={"nope": 1}, headers=bearer(make_token())).status_code == 422
    assert client.post("/items", json={"nope": 1}).status_code == 401  # authentication comes first


def test_authentication_runs_before_other_dependencies(auth: KeycloakAuth) -> None:
    calls: list[str] = []

    def expensive() -> None:
        calls.append("expensive")

    app = FastAPI()

    @app.get("/d")
    @auth.RolesAllowed(["reader"])
    async def handler(_: None = Depends(expensive)) -> str:
        return "ok"

    client = client_for(app)
    assert client.get("/d").status_code == 401
    assert client.get("/d", headers=bearer(make_token(["other"]))).status_code == 403
    assert calls == []
    assert client.get("/d", headers=bearer(make_token())).status_code == 200
    assert calls == ["expensive"]


def test_stacked_decorators_require_both(auth: KeycloakAuth) -> None:
    app = FastAPI()

    @app.get("/both")
    @auth.RolesAllowed(["reader"])
    @auth.RolesAllowed(["writer"])
    async def handler() -> str:
        return "ok"

    client = client_for(app)
    assert client.get("/both", headers=bearer(make_token(["reader", "writer"]))).status_code == 200
    assert client.get("/both", headers=bearer(make_token(["reader"]))).status_code == 403


def test_dependency_style(auth: KeycloakAuth) -> None:
    app = FastAPI()

    @app.get("/me")
    def me(claims: Claims = Depends(auth.authenticated)) -> dict[str, Any]:
        return {"sub": claims["sub"], "current": auth.current_claims == claims}

    @app.get("/admin")
    async def admin(claims: Claims = Depends(auth.require_roles(["admin"]))) -> str:
        return str(claims["preferred_username"])

    @app.get("/all", dependencies=[Depends(auth.require_roles(["reader", "admin"], match="all"))])
    async def everything() -> str:
        return "ok"

    client = client_for(app)
    assert client.get("/me", headers=bearer(make_token([]))).json() == {"sub": "user-1", "current": True}
    assert client.get("/me").status_code == 401
    assert client.get("/admin", headers=bearer(make_token(["admin"]))).json() == "alice"
    assert client.get("/admin", headers=bearer(make_token(["reader"]))).status_code == 403
    assert client.get("/all", headers=bearer(make_token(["reader", "admin"]))).status_code == 200
    assert client.get("/all", headers=bearer(make_token(["admin"]))).status_code == 403


def test_router_wide_dependency_verifies_once(auth: KeycloakAuth, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0
    verify = auth.verify_token

    async def counting(token: str) -> Claims:
        nonlocal calls
        calls += 1
        return await verify(token)

    monkeypatch.setattr(auth, "verify_token", counting)
    app = FastAPI(dependencies=[Depends(auth.authenticated)])

    @app.get("/x")
    @auth.RolesAllowed(["reader"])
    async def handler(claims: Claims = Depends(auth.authenticated)) -> str:
        return str(claims["sub"])

    assert client_for(app).get("/x", headers=bearer(make_token())).json() == "user-1"
    assert calls == 1


def test_get_user_info_uses_the_current_token(auth: KeycloakAuth, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth.keycloak_client, "userinfo", lambda token: {"sub": "user-1", "token": token})
    app = FastAPI()

    @app.get("/info")
    @auth.RolesAllowed(["reader"])
    def info() -> Any:
        return auth.get_user_info()

    token = make_token()
    assert client_for(app).get("/info", headers=bearer(token)).json() == {"sub": "user-1", "token": token}
    assert auth.get_user_info() is None  # outside a request


@pytest.mark.anyio
@pytest.mark.parametrize("sync", [False, True])
async def test_concurrent_requests_keep_their_own_token_and_claims(auth: KeycloakAuth, sync: bool) -> None:
    """1.x stored the token on the shared instance, so concurrent requests saw each other's token."""
    app = FastAPI()
    async_barrier, thread_barrier = asyncio.Barrier(2), threading.Barrier(2, timeout=5)

    def snapshot() -> dict[str, Any]:
        claims = auth.current_claims or {}
        return {"sub": claims.get("sub"), "token": auth.current_token, "roles": sorted(auth.current_roles)}

    if sync:
        @app.get("/me")
        @auth.RolesAllowed(["reader"])
        def me() -> dict[str, Any]:
            before = snapshot()
            thread_barrier.wait()  # both requests are inside their handlers now
            return {"before": before, "after": snapshot()}
    else:
        @app.get("/me")
        @auth.RolesAllowed(["reader"])
        async def me() -> dict[str, Any]:
            before = snapshot()
            await async_barrier.wait()
            return {"before": before, "after": snapshot()}

    tokens = {"alice": make_token(["reader"], sub="alice"), "bob": make_token(["reader", "bob-role"], sub="bob")}
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        responses = await asyncio.gather(*(client.get("/me", headers=bearer(t)) for t in tokens.values()))
    for (sub, token), response in zip(tokens.items(), responses, strict=True):
        body = response.json()
        assert body["before"] == body["after"]
        assert body["after"]["sub"] == sub and body["after"]["token"] == token
    assert responses[1].json()["after"]["roles"] == ["bob-role", "reader"]


def test_openapi(auth: KeycloakAuth) -> None:
    app = FastAPI()

    @app.get("/items")
    @auth.RolesAllowed(["reader"])
    async def items(limit: int = 10, authorization: str | None = Header(default=None)) -> list[int]:
        return []

    schema = app.openapi()
    operation = schema["paths"]["/items"]["get"]
    assert {p["name"] for p in operation["parameters"]} == {"limit", "authorization"}
    assert operation["security"] == [{"HTTPBearer": []}]
    assert schema["components"]["securitySchemes"]["HTTPBearer"]["scheme"] == "bearer"


def test_invalid_arguments(auth: KeycloakAuth) -> None:
    with pytest.raises(ValueError):
        auth.RolesAllowed([])
    with pytest.raises(ValueError):
        auth.require_roles(["x"], match="some")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        KeycloakAuth(singleton=False, role_source="everything")  # type: ignore[arg-type]


def test_dependency_override_for_app_tests(auth: KeycloakAuth) -> None:
    """Apps can fake the caller in their tests by overriding auth.authenticated; role checks still apply."""
    app = FastAPI()

    @app.get("/admin")
    @auth.RolesAllowed(["admin"])
    async def admin() -> str:
        return "ok"

    app.dependency_overrides[auth.authenticated] = lambda: {"sub": "t", "resource_access": {"api": {"roles": ["admin"]}}}
    client = client_for(app)
    assert client.get("/admin").status_code == 200
    app.dependency_overrides[auth.authenticated] = lambda: {"sub": "t"}
    assert client.get("/admin").status_code == 403
