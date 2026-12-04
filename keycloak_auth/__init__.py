"""Keycloak authentication and role-based access control for FastAPI."""

from .keycloak_auth import DEFAULT_ALGORITHMS, Claims, InvalidTokenError, KeycloakAuth, KeycloakUnavailableError

__version__ = "2.0.0"

__all__ = [
    "DEFAULT_ALGORITHMS",
    "Claims",
    "InvalidTokenError",
    "KeycloakAuth",
    "KeycloakUnavailableError",
    "__version__",
]
