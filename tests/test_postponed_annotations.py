"""Routes in a module with postponed (string) annotations, which FastAPI must still resolve."""

from __future__ import annotations

from fastapi import FastAPI, Header
from pydantic import BaseModel
from support import bearer, client_for, make_token

from keycloak_auth import KeycloakAuth


class Item(BaseModel):
    name: str


def test_string_annotations_resolve(auth: KeycloakAuth) -> None:
    app = FastAPI()

    @app.post("/items")
    @auth.RolesAllowed(["reader"])
    def create(item: Item, authorization: str | None = Header(default=None)) -> Item:
        return item

    client = client_for(app)
    assert client.post("/items", json={"name": "n"}, headers=bearer(make_token())).json() == {"name": "n"}
    assert client.post("/items", json={"name": "n"}).status_code == 401
