# **FastAPI Keycloak Auth** [![PyPI](https://img.shields.io/pypi/v/fastapi-keycloak-auth)](https://pypi.org/project/fastapi-keycloak-auth/) ![Python](https://img.shields.io/pypi/pyversions/fastapi-keycloak-auth) ![License](https://img.shields.io/badge/license-MIT-green)
<br>
<img src="https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white"  alt="Fast API"/>
<img src="https://img.shields.io/badge/Keycloak-103060?style=for-the-badge&logo=keycloak&logoColor=white"  alt="Keycloak"/>

A lightweight library to secure FastAPI APIs with Keycloak access tokens and **role-based access control (RBAC)**,
with minimal configuration.

---

## **Features**

- Verifies Keycloak access tokens locally: signature (realm JWKS), expiry, not-before, issuer, optional audience and
  token type.
- Realm roles, client roles, or both; require any or all of a list of roles.
- Idiomatic FastAPI dependencies (`Depends(auth.require_roles([...]))`) and the 1.x `@auth.RolesAllowed([...])`
  decorator, for `async def` and plain `def` routes.
- Correct responses: 401 with `WWW-Authenticate: Bearer`, 403 for missing roles, 503 when Keycloak is unreachable,
  never a 500 for an auth problem, and generic (configurable) error bodies.
- Signing keys cached with a TTL, fetched off the event loop, refreshed once on key rotation.
- Per-request state in context variables: safe under concurrency.
- Fully typed (`py.typed`).

---

## **Requirements**

- **Python**: 3.11 or higher
- **FastAPI**: 0.115.0 or higher
- **python-keycloak**: 5.1.1 or higher
- **jwcrypto**: 1.5.6 or higher
- A Keycloak server that signs access tokens with an asymmetric key (the default, RS256)

---

## **Installation**

```bash
pip install fastapi-keycloak-auth
```

---

## **Usage**

### **1. Create a `KeycloakAuth` instance**

Pass the Keycloak settings as arguments:

```python
from keycloak_auth import KeycloakAuth

auth = KeycloakAuth(
    server_url="https://keycloak.example.com/",  # with /auth/ on Keycloak 16 and older
    client_id="my-api",
    realm_name="my-realm",
    client_secret_key="...",  # only needed for get_client_token()
    use_resource_access=True,  # client roles; False (the default) for realm roles
)
```

or set them as environment variables (handy in containers). They are read when the instance is created:

```bash
export KEYCLOAK_URL=https://keycloak.example.com/
export KEYCLOAK_CLIENT_ID=my-api
export KEYCLOAK_REALM_NAME=my-realm
export KEYCLOAK_CLIENT_SECRET=...
```

```python
auth = KeycloakAuth()  # or KeycloakAuth.get_instance()
```

`from keycloak_auth.keycloak_auth import KeycloakAuth` (the 1.x import path) works too.

### **2. Protect routes**

#### Dependency style (recommended)

```python
from fastapi import Depends, FastAPI

from keycloak_auth import Claims

app = FastAPI()


@app.get("/me")
async def me(claims: Claims = Depends(auth.authenticated)):  # any valid token
    return {"user": claims["preferred_username"]}


@app.get("/admin")
async def admin(claims: Claims = Depends(auth.require_roles(["admin"]))):
    return {"message": "Hello Admin"}


@app.get("/reports", dependencies=[Depends(auth.require_roles(["reports", "auditor"], match="all"))])
def reports():  # plain def routes are fine
    return []
```

The dependencies return the verified token claims, and add the Bearer scheme to the OpenAPI document (the
"Authorize" button in Swagger UI). They can also protect a whole router: `APIRouter(dependencies=[...])`.

#### Decorator style (1.x)

```python
@app.get("/user")
@auth.RolesAllowed(["admin", "user"])  # any of these roles
async def user_route():
    return {"message": "Hello User"}


@app.get("/audit")
@auth.RolesAllowed(["reports", "auditor"], match="all")  # all of these roles
def audit_route():
    return []
```

Routes no longer need the `authorization: str | None = Header(default=None)` parameter that 1.x required. Routes
that still declare it keep working, and now receive the header value.

### **3. Read the caller in a handler**

```python
@app.get("/whoami")
@auth.RolesAllowed(["user"])
async def whoami():
    return {
        "sub": auth.current_claims["sub"],      # verified claims of this request
        "roles": sorted(auth.current_roles),    # roles from the configured role source
        "token": auth.current_token,            # the raw bearer token
    }
```

These are per request (context variables), so concurrent requests never see each other's values. Outside an
authenticated request they are `None` (`current_roles` is empty). `auth.roles_from(claims)` gives the roles of any
claims dict.

`auth.get_user_info()` calls Keycloak's userinfo endpoint with the current token and `auth.get_client_token()` gets
a client-credentials token for this client. Both are blocking HTTP calls: from an `async def` route, run them with
`await fastapi.concurrency.run_in_threadpool(auth.get_user_info)`.

`await auth.verify_token(token)` verifies a token outside a route (for example in a WebSocket handler); it returns
the claims or raises `InvalidTokenError` / `KeycloakUnavailableError`.

---

## **Configuration**

| Argument | Environment variable | Default | Description |
| --- | --- | --- | --- |
| `server_url` | `KEYCLOAK_URL` | | Keycloak base URL, e.g. `https://keycloak.example.com/` (`.../auth/` on Keycloak 16 and older). |
| `client_id` | `KEYCLOAK_CLIENT_ID` | | The client this API belongs to. |
| `realm_name` | `KEYCLOAK_REALM_NAME` | | The realm. |
| `client_secret_key` | `KEYCLOAK_CLIENT_SECRET` | | Client secret, for `get_client_token()`. |
| `use_resource_access` | | `False` | 1.x switch: `True` reads client roles, `False` realm roles. |
| `role_source` | | from `use_resource_access` | `"realm"` (`realm_access.roles`), `"client"` (`resource_access[role_client_id].roles`) or `"both"`. |
| `role_client_id` | | `client_id` | Client whose roles count, when reading client roles. |
| `issuer` | | `<server_url>/realms/<realm_name>` | Expected `iss`. Set it when tokens are issued under another URL than `server_url` (e.g. a public hostname). |
| `verify_issuer` | | `True` | `False` skips the issuer check. |
| `audience` | | `None` | Expected `aud` (a string or a list, any match). Not checked when `None`. |
| `token_type` | | `"Bearer"` | Expected `typ` claim (rejects ID and refresh tokens). `None` skips the check. |
| `algorithms` | | RS, PS, ES 256/384/512 and EdDSA | Accepted signature algorithms. |
| `leeway` | | `0` | Clock-skew allowance in seconds for `exp` and `nbf`. |
| `key_cache_ttl` | | `600` | Seconds the realm signing keys are cached. |
| `timeout` | | `10` | Seconds for HTTP calls to Keycloak. |
| `keycloak_client` | | built from the settings | Your own configured `KeycloakOpenID` (custom TLS, proxies, ...). |
| `unauthorized_detail` | | `"Not authenticated"` | `detail` of 401 responses (any JSON value). |
| `forbidden_detail` | | `"Forbidden"` | `detail` of 403 responses. |
| `unavailable_detail` | | `"Authentication service unavailable"` | `detail` of 503 responses. |
| `singleton` | | `True` | See below. |

Empty or omitted connection settings fall back to the environment variables. Everything after
`use_resource_access` is keyword-only.

### Singleton or independent instances

As in 1.x, `KeycloakAuth` is a singleton by default: every `KeycloakAuth(...)` call (and `KeycloakAuth.get_instance()`)
returns the same object, configured by the first call; later arguments are ignored. For several realms or clients
in one app, create independent instances:

```python
internal = KeycloakAuth(server_url=..., client_id="internal-api", realm_name="staff", singleton=False)
partners = KeycloakAuth(server_url=..., client_id="partner-api", realm_name="partners", singleton=False)
```

---

## **Responses**

| Status | When | Body (default) | `WWW-Authenticate` |
| --- | --- | --- | --- |
| 401 | No `Authorization` header, or not the `Bearer` scheme | `{"detail": "Not authenticated"}` | `Bearer` |
| 401 | Malformed token, bad signature, unknown signing key, expired, not yet valid, wrong issuer, wrong audience, not an access token | `{"detail": "Not authenticated"}` | `Bearer error="invalid_token"` |
| 403 | Valid token without an allowed role (including no `resource_access`, no entry for the client, no `realm_access`) | `{"detail": "Forbidden"}` | `Bearer error="insufficient_scope"` |
| 503 | Keycloak cannot be reached to get the signing keys (and none are cached for the token) | `{"detail": "Authentication service unavailable"}` | |

Authentication runs before FastAPI validates the request and before the route's other dependencies. The reason a
token was rejected is logged at debug level on the `keycloak_auth` logger, without token contents.

### Signing keys

Tokens are verified locally against the realm's JSON Web Key Set (`/realms/<realm>/protocol/openid-connect/certs`).
The keys are cached for `key_cache_ttl` seconds and fetched in a worker thread, one fetch at a time. A token signed
with a key id that is not cached triggers one immediate refetch, so key rotation needs no restart; fetches are at
least 10 seconds apart, so tokens with made-up key ids cannot flood Keycloak. If a refresh fails, the cached keys
keep working; with no usable keys the response is 503.

---

## **Testing your app**

Override the authentication dependency to fake the caller; role checks still apply to the claims you return:

```python
app.dependency_overrides[auth.authenticated] = lambda: {
    "sub": "test-user",
    "resource_access": {"my-api": {"roles": ["admin"]}},
}
```

(`auth.current_claims` is not set when the dependency is overridden.) Tests written for 1.x that replace
`auth.keycloak_client.decode_token` with a fake keep working: when it is replaced, it is used to decode tokens.

---

## **Migrating from 1.x**

Most apps upgrade without code changes. Check these:

1. **Status codes and bodies.** Invalid tokens are now 401 (not 500), valid tokens without the role 403 (not 500), and
   Keycloak outages 503. Bodies are generic; clients that matched on the 1.x messages ("Authorization token
   expired", ...) should use the status code.
2. **Issuer.** Tokens must be issued by `<server_url>/realms/<realm_name>`. If your API reaches Keycloak at a
   different URL than the one in the tokens' `iss`, pass `issuer=` (or `verify_issuer=False`).
3. **Realm roles.** `use_resource_access=False` now reads `realm_access.roles` (1.x looked in a place that never
   exists, so realm roles never matched).
4. **Leeway.** No clock-skew allowance by default (1.x allowed 60 seconds); pass `leeway=60` to keep it.
5. **ID tokens** are rejected; send access tokens (or pass `token_type=None`).
6. **python-jose** is no longer installed by this library; drop it from your requirements unless you use it.
7. **Python 3.11+.**
8. **Clean-ups you can now make:**
   - Drop the `authorization: str | None = Header(default=None)` parameters that only existed for `RolesAllowed`.
   - Plain `def` routes can be decorated directly; wrappers that ran sync handlers in the threadpool are not needed.
   - Replace code that decoded the token again to read claims (`auth.keycloak_client.decode_token(...)`) with
     `auth.current_claims` / `auth.current_roles`, or with `claims: Claims = Depends(auth.require_roles([...]))`.
     Re-decoding through python-keycloak fetches the realm key over HTTP on every call.
   - Remove caching or patching of `keycloak_client.public_key`: this library caches the keys itself and does not
     call `public_key()`.

See the [changelog](https://github.com/SahasPunchihewa/fastapi-keycloak-auth/blob/main/CHANGELOG.md) for the full list.

---

## **Releasing**

Releases are published to PyPI by `.github/workflows/publish.yml` through
[Trusted Publishing](https://docs.pypi.org/trusted-publishers/), so no API token is stored anywhere:

1. Set `__version__` in `keycloak_auth/__init__.py` and add the release notes to `CHANGELOG.md`; merge to `main`.
2. Create a GitHub Release from `main` with the tag `v<version>` (for example `v2.0.0`).
3. The workflow checks that the tag matches `__version__`, runs the tests, builds the sdist and wheel, checks them
   with `twine check --strict` and uploads them to PyPI from the `pypi` environment.

One-time setup: on PyPI, add a GitHub trusted publisher to the project (owner `SahasPunchihewa`, repository
`fastapi-keycloak-auth`, workflow `publish.yml`, environment `pypi`), and create the `pypi` environment in the
GitHub repository settings (optionally with yourself as a required reviewer and only `v*` tags allowed to deploy).

## **License**

This project is licensed under the MIT License - see the [LICENSE](https://github.com/SahasPunchihewa/fastapi-keycloak-auth/blob/main/LICENSE) file for details.
