"""Keycloak bearer-token authentication and role-based access control for FastAPI."""

import inspect
import itertools
import json
import logging
import os
import re
import threading
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping
from contextvars import ContextVar
from functools import wraps
from typing import Any, Literal, TypeVar, cast

from fastapi import Depends, Header, HTTPException, Security
from fastapi.concurrency import run_in_threadpool
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwcrypto import jwt
from keycloak import KeycloakOpenID

from ._signing_keys import KeycloakUnavailableError, SigningKeys

__all__ = ["DEFAULT_ALGORITHMS", "Claims", "InvalidTokenError", "KeycloakAuth", "KeycloakUnavailableError"]

Claims = dict[str, Any]
RoleSource = Literal["realm", "client", "both"]
Match = Literal["any", "all"]
F = TypeVar("F", bound=Callable[..., Any])

log = logging.getLogger("keycloak_auth")

DEFAULT_ALGORITHMS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA")
_COMPACT_JWS = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_bearer = HTTPBearer(auto_error=False, bearerFormat="JWT", description="A Keycloak access token")
_route_ids = itertools.count()


class InvalidTokenError(Exception):
    """The token is malformed, not signed by the realm, expired, or fails the issuer, audience or type checks."""


class KeycloakAuth:
    """Verifies Keycloak access tokens and checks their roles for FastAPI routes.

    By default the class is a singleton (as in 1.x): every `KeycloakAuth(...)` call returns the same object and
    only the first call's arguments are used. Pass `singleton=False` for an independent instance, e.g. one per
    realm or client.
    """

    _instance: "KeycloakAuth | None" = None
    _instance_lock = threading.Lock()
    _init_lock = threading.Lock()

    def __new__(cls, *args: Any, singleton: bool = True, **kwargs: Any) -> "KeycloakAuth":
        if not singleton:
            return super().__new__(cls)
        with cls._instance_lock:
            instance = cls.__dict__.get("_instance")
            if instance is None:
                instance = cls._instance = super().__new__(cls)
            return cast("KeycloakAuth", instance)

    def __init__(
        self,
        server_url: str | None = None,
        client_id: str | None = None,
        realm_name: str | None = None,
        client_secret_key: str | None = None,
        use_resource_access: bool = False,
        *,
        singleton: bool = True,
        role_source: RoleSource | None = None,
        role_client_id: str | None = None,
        issuer: str | None = None,
        verify_issuer: bool = True,
        audience: str | Iterable[str] | None = None,
        token_type: str | None = "Bearer",
        algorithms: Iterable[str] = DEFAULT_ALGORITHMS,
        leeway: float = 0,
        key_cache_ttl: float = 600,
        timeout: int = 10,
        keycloak_client: KeycloakOpenID | None = None,
        unauthorized_detail: Any = "Not authenticated",
        forbidden_detail: Any = "Forbidden",
        unavailable_detail: Any = "Authentication service unavailable",
    ) -> None:
        """Configure the instance. Empty or omitted connection settings fall back to the environment variables
        KEYCLOAK_URL, KEYCLOAK_CLIENT_ID, KEYCLOAK_REALM_NAME and KEYCLOAK_CLIENT_SECRET, read now.

        Roles come from `role_source`: "realm" (realm_access.roles), "client" (resource_access[role_client_id]
        .roles, role_client_id defaulting to client_id) or "both". Without it, `use_resource_access` picks
        "client" (True) or "realm" (False), as in 1.x. See the README for every option.
        """
        with self._init_lock:
            if self.__dict__.get("_initialized"):
                return
            self.server_url = server_url or os.environ.get("KEYCLOAK_URL") or ""
            self.client_id = client_id or os.environ.get("KEYCLOAK_CLIENT_ID") or ""
            self.realm_name = realm_name or os.environ.get("KEYCLOAK_REALM_NAME") or ""
            self.client_secret_key = client_secret_key or os.environ.get("KEYCLOAK_CLIENT_SECRET") or ""
            self.use_resource_access = use_resource_access
            self.role_source: RoleSource = role_source or ("client" if use_resource_access else "realm")
            if self.role_source not in ("realm", "client", "both"):
                raise ValueError(f"role_source must be 'realm', 'client' or 'both', not {self.role_source!r}")
            self.role_client_id = role_client_id or self.client_id
            realm_issuer = f"{self.server_url.rstrip('/')}/realms/{self.realm_name}"
            self.issuer: str | None = (issuer or realm_issuer) if verify_issuer else None
            self.audience: list[str] | None = [audience] if isinstance(audience, str) else list(audience or []) or None
            self.token_type = token_type
            self.algorithms = list(algorithms)
            self.leeway = leeway
            self.unauthorized_detail = unauthorized_detail
            self.forbidden_detail = forbidden_detail
            self.unavailable_detail = unavailable_detail
            # python-keycloak urljoin()s paths onto the URL, which drops a last path segment without a slash.
            base_url = self.server_url if not self.server_url or self.server_url.endswith("/") else f"{self.server_url}/"
            self.keycloak_client = keycloak_client or KeycloakOpenID(
                server_url=base_url,
                client_id=self.client_id,
                realm_name=self.realm_name,
                client_secret_key=self.client_secret_key,
                timeout=timeout,
            )
            self._signing_keys = SigningKeys(lambda: self.keycloak_client.certs(), ttl=key_cache_ttl)
            self._token: ContextVar[str | None] = ContextVar(f"keycloak_auth_token_{id(self)}", default=None)
            self._claims: ContextVar[Claims | None] = ContextVar(f"keycloak_auth_claims_{id(self)}", default=None)
            self._initialized = True

    @classmethod
    def get_instance(cls) -> "KeycloakAuth":
        """The shared instance, created from the environment variables if it does not exist yet."""
        return cls()

    # ----- the current request -----

    @property
    def current_token(self) -> str | None:
        """The verified bearer token of the current request (None outside an authenticated request)."""
        return self._token.get()

    @property
    def current_claims(self) -> Claims | None:
        """The verified token claims of the current request (None outside an authenticated request)."""
        return self._claims.get()

    @property
    def current_roles(self) -> frozenset[str]:
        """The roles of the current request's token, from the configured role source."""
        claims = self._claims.get()
        return self.roles_from(claims) if claims is not None else frozenset()

    def roles_from(self, claims: Mapping[str, Any]) -> frozenset[str]:
        """The roles in verified token claims, from the configured role source (empty when absent)."""
        roles: set[str] = set()
        if self.role_source in ("realm", "both"):
            roles |= _roles_in(claims.get("realm_access"))
        if self.role_source in ("client", "both"):
            resource_access = claims.get("resource_access")
            if isinstance(resource_access, dict):
                roles |= _roles_in(resource_access.get(self.role_client_id))
        return frozenset(roles)

    # ----- token verification -----

    async def verify_token(self, token: str) -> Claims:
        """The claims of a valid access token. Raises InvalidTokenError, or KeycloakUnavailableError when the
        realm's signing keys cannot be fetched. Keys are cached and fetched off the event loop."""
        replaced = vars(self.keycloak_client).get("decode_token")
        if replaced is not None:  # 1.x compatibility: tests commonly replace keycloak_client.decode_token
            try:
                claims = await run_in_threadpool(replaced, token)
            except Exception as exc:  # noqa: BLE001 - whatever the replacement raises means "invalid"
                raise InvalidTokenError(f"decode_token rejected the token ({type(exc).__name__})") from None
            if not isinstance(claims, dict):
                raise InvalidTokenError("decode_token did not return claims")
            return claims

        if not _COMPACT_JWS.fullmatch(token):
            raise InvalidTokenError("not a compact JWS")
        check_claims: dict[str, Any] = {"exp": None}
        if self.issuer:
            check_claims["iss"] = self.issuer
        if self.audience:
            check_claims["aud"] = self.audience
        try:
            parsed = jwt.JWT(jwt=token, algs=self.algorithms, check_claims=check_claims, expected_type="JWS")
            kid = parsed.token.jose_header.get("kid")
        except Exception as exc:  # noqa: BLE001 - attacker-controlled input: any parse failure is "invalid"
            raise InvalidTokenError(f"malformed ({type(exc).__name__})") from None

        cached = self._signing_keys.fresh()
        keys = cached if cached is not None else await run_in_threadpool(self._signing_keys.get)
        if isinstance(kid, str) and not keys.get_keys(kid):  # signed with a key we do not know (yet): rotation?
            keys = await run_in_threadpool(self._signing_keys.get, self._signing_keys.min_interval, False)

        try:
            parsed.leeway = self.leeway
            parsed.validate(keys)
            claims = json.loads(parsed.claims)
        except Exception as exc:  # noqa: BLE001 - signature, expiry, issuer, audience or format
            raise InvalidTokenError(type(exc).__name__) from None
        if not isinstance(claims, dict):
            raise InvalidTokenError("claims are not an object")
        nbf = claims.get("nbf")
        if isinstance(nbf, int | float) and nbf > time.time() + self.leeway:
            raise InvalidTokenError("not yet valid")
        if self.token_type and str(claims.get("typ", "")).lower() != self.token_type.lower():
            raise InvalidTokenError("unexpected token type")
        return claims

    # ----- FastAPI dependencies -----

    async def authenticated(self, credentials: HTTPAuthorizationCredentials | None = Security(_bearer)) -> Claims:
        """FastAPI dependency: the claims of the request's valid bearer token.

        Responds 401 (missing, malformed or invalid token) or 503 (Keycloak unreachable). Use it as
        `Depends(auth.authenticated)`; it also makes `current_token` and `current_claims` available.
        """
        self._token.set(None)
        self._claims.set(None)
        if credentials is None:
            log.debug("Rejected request: no bearer token")
            raise self._unauthorized(token_given=False)
        token = credentials.credentials.strip()
        try:
            claims = await self.verify_token(token)
        except InvalidTokenError as exc:
            log.debug("Rejected bearer token: %s", exc)
            raise self._unauthorized(token_given=True) from None
        except KeycloakUnavailableError:
            raise HTTPException(status_code=503, detail=self.unavailable_detail) from None
        self._token.set(token)
        self._claims.set(claims)
        return claims

    def require_roles(self, roles: str | Iterable[str], *, match: Match = "any") -> Callable[..., Awaitable[Claims]]:
        """A FastAPI dependency that requires a valid token holding any (default) or all of `roles`.

        Use it as `Depends(auth.require_roles(["admin"]))`; it returns the token claims and responds 401, 403
        (valid token without the roles) or 503.
        """
        required = frozenset([roles] if isinstance(roles, str) else roles)
        if not required:
            raise ValueError("roles must not be empty; use auth.authenticated to allow any valid token")
        if match not in ("any", "all"):
            raise ValueError(f"match must be 'any' or 'all', not {match!r}")

        async def has_roles(claims: Claims = Depends(self.authenticated)) -> Claims:
            held = self.roles_from(claims)
            if not (required <= held if match == "all" else required & held):
                log.debug("Forbidden: the token does not hold the required roles")
                raise HTTPException(
                    status_code=403,
                    detail=self.forbidden_detail,
                    headers={"WWW-Authenticate": 'Bearer error="insufficient_scope"'},
                )
            return claims

        return has_roles

    def RolesAllowed(self, roles: str | Iterable[str], *, match: Match = "any") -> Callable[[F], F]:  # noqa: N802
        """Route decorator (1.x style): require a valid token holding any (default) or all of `roles`.

        Works on `async def` and plain `def` routes (run in the threadpool) and keeps the signature FastAPI reads.
        The route no longer needs an `authorization` parameter; if it has one, it receives the header value.
        """
        dependency = self.require_roles(roles, match=match)
        param = f"keycloak_auth_roles_{next(_route_ids)}"

        def decorator(func: F) -> F:
            @wraps(func)
            async def endpoint(*args: Any, **kwargs: Any) -> Any:
                kwargs.pop(param, None)
                if inspect.iscoroutinefunction(func):
                    return await func(*args, **kwargs)
                result = await run_in_threadpool(func, *args, **kwargs)
                return await result if inspect.isawaitable(result) else result

            endpoint.__signature__ = _with_dependency(func, param, dependency)  # type: ignore[attr-defined]
            return cast(F, endpoint)

        return decorator

    # ----- Keycloak calls -----

    def get_client_token(self) -> str | None:
        """An access token for this client (client credentials grant), or None on failure. Blocking."""
        try:
            token = self.keycloak_client.token(grant_type="client_credentials")
            return cast(str, token["access_token"])
        except Exception as exc:  # noqa: BLE001
            log.error("Could not get a client token from Keycloak (%s)", type(exc).__name__)
            return None

    def get_user_info(self) -> dict[str, Any] | None:
        """Keycloak's userinfo for the current request's token, or None. Blocking (an HTTP call to Keycloak)."""
        token = self.current_token
        if not token:
            return None
        try:
            info = self.keycloak_client.userinfo(token)
        except Exception as exc:  # noqa: BLE001
            log.error("Could not get user info from Keycloak (%s)", type(exc).__name__)
            return None
        return info if isinstance(info, dict) else None

    @staticmethod
    def get_authorization_header(authorization: str | None = Header(default=None)) -> str | None:
        """1.x helper dependency: the raw Authorization header."""
        return authorization

    def _unauthorized(self, token_given: bool) -> HTTPException:
        challenge = 'Bearer error="invalid_token"' if token_given else "Bearer"
        return HTTPException(status_code=401, detail=self.unauthorized_detail, headers={"WWW-Authenticate": challenge})


def _roles_in(access: object) -> set[str]:
    roles = access.get("roles") if isinstance(access, dict) else None
    return {role for role in roles if isinstance(role, str)} if isinstance(roles, list) else set()


def _with_dependency(func: Callable[..., Any], name: str, dependency: Callable[..., Any]) -> inspect.Signature:
    """`func`'s signature with `name = Depends(dependency)` first, so FastAPI checks auth before anything else.

    The parameters become keyword-only (FastAPI passes everything by keyword) so the new one can lead.
    Annotations are resolved here when possible, as older FastAPI versions look them up in this module.
    """
    try:
        signature = inspect.signature(func, eval_str=True)
    except Exception:  # noqa: BLE001 - e.g. names only imported under TYPE_CHECKING
        signature = inspect.signature(func)
    kinds = inspect.Parameter
    params = [kinds(name, kinds.KEYWORD_ONLY, default=Depends(dependency))]
    params += [
        p.replace(kind=kinds.KEYWORD_ONLY)
        for p in signature.parameters.values()
        if p.kind not in (kinds.VAR_POSITIONAL, kinds.VAR_KEYWORD)
    ]
    params += [p for p in signature.parameters.values() if p.kind is kinds.VAR_KEYWORD]
    return signature.replace(parameters=params)
