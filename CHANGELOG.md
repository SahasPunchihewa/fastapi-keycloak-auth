# Changelog

All notable changes to this project are documented here. The project follows [Semantic Versioning](https://semver.org/).

## 2.0.0

A security and correctness release. Token verification, error handling and per-request state were rewritten; the
1.x API (`KeycloakAuth(...)`, `@auth.RolesAllowed([...])`, `keycloak_client`, `client_id`, `current_token`,
`get_client_token()`, `get_user_info()`, `get_instance()`) keeps working.

### Breaking changes

- **Status codes.** Every authentication problem is now a 401 and every authorization problem a 403; an auth problem
  is never a 500 any more:
  - 401 for a missing header, a non-Bearer scheme, a malformed token, a bad signature, an expired or not-yet-valid
    token, a wrong issuer, a wrong audience (when configured) or a token that is not an access token. 1.x returned
    500 for most of these.
  - 403 for a valid token without an allowed role, including a token with no `resource_access`, no entry for the
    client or no `realm_access`. 1.x returned 500 (`KeyError`).
  - 503 when Keycloak cannot be reached to get the realm signing keys.
  - 401 responses carry `WWW-Authenticate: Bearer` (RFC 6750), with `error="invalid_token"` when a token was sent;
    403 responses carry `WWW-Authenticate: Bearer error="insufficient_scope"`.
- **Error bodies.** One generic body per status: `{"detail": "Not authenticated"}`, `{"detail": "Forbidden"}` and
  `{"detail": "Authentication service unavailable"}`, configurable with `unauthorized_detail`, `forbidden_detail`
  and `unavailable_detail`. The 1.x messages ("Authorization token missing", "Authorization token expired",
  "Insufficient permissions", "Internal Server Error") are gone.
- **Authentication runs first.** `RolesAllowed` now checks the token before FastAPI validates the request and runs
  the route's other dependencies, so an unauthenticated request with invalid parameters gets 401 instead of 422, and
  dependencies such as database sessions are not opened for rejected requests.
- **Realm roles.** With `use_resource_access=False` (the default) roles are read from `realm_access.roles`. 1.x read
  `realm_access[client_id].roles`, which never exists in a Keycloak token, so realm roles never matched.
- **Issuer check.** The token's `iss` must be the realm issuer, `<server_url>/realms/<realm_name>`. If tokens are
  issued under another URL (for example a public hostname while the API reaches Keycloak internally), pass
  `issuer=...`, or `verify_issuer=False`.
- **Token type.** Only access tokens (`typ: Bearer`) are accepted; ID tokens are rejected. `token_type=None` turns
  the check off.
- **No clock-skew leeway by default.** 1.x (through python-keycloak) allowed 60 seconds; set `leeway=60` to keep that.
- **python-jose removed.** The library no longer depends on python-jose (unmaintained, with an unfixed critical CVE).
  Tokens are verified with jwcrypto, which python-keycloak already uses. Remove python-jose from your own
  requirements if nothing else needs it.
- **Python 3.11+** (1.x declared 3.12+, so this widens support). Python 3.10 reached end of life in October 2026 and
  current FastAPI releases require 3.11.
- `RolesAllowed([])` now raises `ValueError` (it used to reject every request); use `Depends(auth.authenticated)` to
  allow any valid token.
- `current_token` is a read-only property.

### Fixed

- Per-request state (`current_token`, and the new `current_claims` / `current_roles`) is kept in context variables.
  1.x stored the token on the shared singleton, so concurrent requests could see each other's token, and
  `get_user_info()` could return another user's profile.
- Environment variable fallbacks (`KEYCLOAK_URL`, `KEYCLOAK_CLIENT_ID`, `KEYCLOAK_REALM_NAME`,
  `KEYCLOAK_CLIENT_SECRET`) are read when the instance is created, not when the module is imported.
- The realm signing keys (JWKS) are cached (10 minutes by default, `key_cache_ttl`) and fetched in a worker thread.
  1.x made a blocking HTTP call to Keycloak on every request, on the event loop. A token signed with an unknown key
  id triggers one immediate refetch (key rotation); fetches are serialized and rate limited, so there is no
  thundering herd and made-up key ids cannot hammer Keycloak. If a refresh fails, the keys already known keep
  working.
- The `Authorization` header is parsed properly (`Bearer` scheme, case-insensitive); 1.x used `split(' ')[1]`.
- Plain `def` routes work with `RolesAllowed` (they run in the threadpool); 1.x awaited them and failed.
- Routes no longer need an `authorization` parameter. When they declare one, it now receives the header value
  (1.x swallowed it).
- No tracebacks are printed and no token contents are logged; rejected tokens are logged at debug level with the
  reason only.
- `server_url` without a trailing slash works (python-keycloak drops the last path segment otherwise).

### Added

- FastAPI dependencies: `Depends(auth.authenticated)` and `Depends(auth.require_roles([...], match="any"|"all"))`,
  both returning the verified claims. They also add the Bearer scheme to the OpenAPI document.
- `match="all"` on `RolesAllowed` and `require_roles`.
- `role_source="realm" | "client" | "both"` and `role_client_id` (roles of another client).
- Options: `issuer`, `verify_issuer`, `audience`, `token_type`, `algorithms`, `leeway`, `key_cache_ttl`, `timeout`,
  `keycloak_client` (bring your own configured `KeycloakOpenID`).
- `singleton=False` for independent instances.
- `auth.current_claims`, `auth.current_roles`, `auth.roles_from(claims)` and `await auth.verify_token(token)`.
- Exceptions `InvalidTokenError` and `KeycloakUnavailableError`; type hints (`py.typed`).

### Packaging

- A single PEP 621 `pyproject.toml` (hatchling) replaces `setup.py` and `requirements.txt`; MIT license metadata.
- Dependencies: `fastapi>=0.115.0`, `python-keycloak>=5.1.1`, `jwcrypto>=1.5.6`. The pinned development environment
  is in `requirements-dev.txt`.
- Tests and a GitHub Actions workflow (Python 3.11 to 3.15, plus the lowest supported dependency versions).

## 1.0.2 and earlier

- The original releases: `KeycloakAuth` and the `RolesAllowed` decorator.
