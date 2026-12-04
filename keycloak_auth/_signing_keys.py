"""The realm's token signing keys, fetched from Keycloak and cached."""

import json
import logging
import threading
import time
from collections.abc import Callable
from typing import Any

from jwcrypto import jwk

log = logging.getLogger("keycloak_auth")


class KeycloakUnavailableError(Exception):
    """Keycloak could not be reached (or returned no usable keys) to verify a token."""


class SigningKeys:
    """A thread-safe, time-limited cache of the realm's JWKS.

    `fresh()` never blocks and is safe on the event loop. `get()` may fetch from Keycloak, so it runs in a worker
    thread: one thread fetches while the others wait on the lock and then reuse its result, so a cache expiry or a
    key rotation costs Keycloak one request, not one per waiting request. Fetches (successful or failed) are at
    least `min_interval` seconds apart, so tokens with made-up key ids or an outage cannot hammer Keycloak.
    """

    def __init__(self, fetch: Callable[[], Any], ttl: float, min_interval: float = 10.0) -> None:
        self._fetch = fetch
        self.ttl = ttl
        self.min_interval = min_interval
        self.clock: Callable[[], float] = time.monotonic
        self._lock = threading.Lock()
        self._cached: tuple[float, jwk.JWKSet] | None = None
        self._last_attempt = float("-inf")

    def fresh(self) -> jwk.JWKSet | None:
        """The cached keys if they are younger than the TTL, else None. Never blocks."""
        cached = self._cached
        if cached is not None and self.clock() - cached[0] < self.ttl:
            return cached[1]
        return None

    def get(self, max_age: float | None = None, allow_stale: bool = True) -> jwk.JWKSet:
        """The keys, refetched when older than `max_age` (default: the TTL). Blocking: call it from a thread.

        With `allow_stale`, keys that are too old are still returned when Keycloak cannot be reached, so an
        outage does not break requests that would verify with the keys already known. Raises
        KeycloakUnavailableError when there are no keys to return.
        """
        max_age = self.ttl if max_age is None else max_age
        with self._lock:
            now = self.clock()
            cached = self._cached
            if cached is not None and now - cached[0] < max_age:
                return cached[1]
            if now - self._last_attempt < self.min_interval:  # the last fetch failed moments ago
                if cached is not None and allow_stale:
                    return cached[1]
                raise KeycloakUnavailableError("Keycloak signing keys unavailable (recent fetch failed)")
            self._last_attempt = now
            try:
                keys = _to_key_set(self._fetch())
            except Exception as exc:  # noqa: BLE001 - any failure to fetch or parse means "unavailable"
                log.warning("Could not fetch the realm signing keys from Keycloak (%s)", type(exc).__name__)
                if cached is not None and allow_stale:
                    return cached[1]
                raise KeycloakUnavailableError("Keycloak signing keys unavailable") from None
            self._cached = (self.clock(), keys)
            return keys


def _to_key_set(certs: Any) -> jwk.JWKSet:
    """A JWKSet of the signature keys in Keycloak's certs response, skipping encryption and unreadable keys."""
    key_set = jwk.JWKSet()
    for entry in certs.get("keys", []) if isinstance(certs, dict) else []:
        if not isinstance(entry, dict) or entry.get("use", "sig") != "sig":
            continue
        try:
            key_set.add(jwk.JWK.from_json(json.dumps(entry)))
        except Exception as exc:  # noqa: BLE001 - one odd key must not hide the others
            log.debug("Skipping a realm key that could not be imported (%s)", type(exc).__name__)
    if not key_set["keys"]:
        raise ValueError("no usable signature keys in the realm's JWKS")
    return key_set
