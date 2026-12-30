"""Authentication and operator identity subsystem: `AuthContext` (PBKDF2 identity digests), `UserContext`, and their `contextvars` bindings."""

from __future__ import annotations

import hashlib
import hmac
import os
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_serializer

from arodonata.core.errors import REDACTED_PLACEHOLDER, MissingConfigurationError

_AUTH_IDENTITY_HMAC_KEY = b"arodonata-v2-auth-identity-hmac-key"


@lru_cache(maxsize=1024)
def _derive_credential_identity_digest(
    user_id: str,
    username: str,
    secret_hash: bytes,
    pepper_hash: bytes,
) -> str:
    """Derive a slow PBKDF2-HMAC-SHA256 24-hex digest for username/password credentials."""
    salt = hashlib.sha256(
        b"arodonata-v2-auth-identity-pbkdf2|" + user_id.encode() + b"|" + username.encode() + b"|" + pepper_hash
    ).digest()
    dk = hashlib.pbkdf2_hmac("sha256", secret_hash, salt, 200_000)
    return dk.hex()[:24]


class _PepperUnsetType:
    """Sentinel distinguishing omitted pepper from explicit `None` or empty string."""


_PEPPER_UNSET: Final[_PepperUnsetType] = _PepperUnsetType()


class AuthContext(BaseModel):
    """Runtime authentication credentials propagated via `contextvars`."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    username: str | None = None
    password: str | None = Field(default=None, repr=False)
    api_key: str | None = Field(default=None, repr=False)
    user_id: str | None = None

    @field_serializer("password", "api_key")
    def _mask_secret_field(self, value: str | None) -> str | None:
        """Mask secret fields during Pydantic serialization without hiding Python attributes."""
        return REDACTED_PLACEHOLDER if value else value

    def model_post_init(self, __context: Any) -> None:
        has_key = bool(self.api_key)
        has_user_pass = bool(self.username and self.password)
        if not has_key and not has_user_pass:
            raise MissingConfigurationError("AuthContext requires either api_key or both username and password.")

    def identity_key_for(self, pepper: SecretStr | str | None | _PepperUnsetType = _PEPPER_UNSET) -> str:
        """Stable cryptographic identifier bound to resolved credentials and an explicit or env pepper (`C4`)."""
        if isinstance(pepper, _PepperUnsetType):
            pepper_str = os.environ.get("ARODONATA_SID_CACHE_KEY", "")
        elif isinstance(pepper, SecretStr):
            pepper_str = pepper.get_secret_value()
        elif isinstance(pepper, str):
            pepper_str = pepper
        else:
            pepper_str = ""
        pepper_raw = pepper_str.encode("utf-8")
        pepper_hash = hashlib.sha256(pepper_raw).digest()
        principal = self.user_id or self.username or "api_key"
        if self.api_key:
            msg = f"api_key|{self.user_id or ''}|{self.username or ''}|{self.api_key}".encode()
            hmac_key = (
                hashlib.sha256(_AUTH_IDENTITY_HMAC_KEY + pepper_hash).digest()
                if pepper_raw
                else _AUTH_IDENTITY_HMAC_KEY
            )
            digest = hmac.new(hmac_key, msg, hashlib.sha256).hexdigest()[:24]
            return f"{principal}:{digest}"
        msg = f"credential|{self.user_id or ''}|{self.username or ''}|{self.username or ''}:{self.password or ''}".encode()
        secret_hash = hashlib.sha256(msg).digest()
        digest = _derive_credential_identity_digest(
            self.user_id or "",
            self.username or "",
            secret_hash,
            pepper_hash,
        )
        return f"{principal}:{digest}"

    @property
    def identity_key(self) -> str:
        """Stable cryptographic identifier bound to the resolved credentials (`C4`)."""
        return self.identity_key_for()

    def __repr__(self) -> str:
        pw = REDACTED_PLACEHOLDER if self.password else None
        key = REDACTED_PLACEHOLDER if self.api_key else None
        return f"AuthContext(username={self.username!r}, user_id={self.user_id!r}, password={pw!r}, api_key={key!r})"

    def __str__(self) -> str:
        return self.__repr__()


class UserContext(BaseModel):
    """Operator and session attribution context propagated via `contextvars`."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    user_id: str
    username: str | None = None
    session_name: str | None = None
    session_description: str | None = None
    client_id: str | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


_current_auth_context: ContextVar[AuthContext | None] = ContextVar("arodonata_auth_context", default=None)
_current_user_context: ContextVar[UserContext | None] = ContextVar("arodonata_user_context", default=None)


def get_auth_context() -> AuthContext | None:
    """Return the active `AuthContext` bound in the current execution context, if any."""
    return _current_auth_context.get()


@contextmanager
def auth_context(
    auth: AuthContext | None = None,
    *,
    username: str | None = None,
    password: str | None = None,
    api_key: str | None = None,
    user_id: str | None = None,
) -> Iterator[AuthContext]:
    """Bind an `AuthContext` to the current `contextvars` scope.

    Warning:
        Never hold `with auth_context(...)` across a `yield` in an async generator (such as SSE streams):
        Python's `ContextVar.reset(token)` fails closed with `ValueError` (or risks cross-request credential
        bleed) when resumed or closed in a different context. Scope `auth_context(...)` tightly around
        individual non-yielding `await` calls instead.
    """
    resolved = (
        auth
        if auth is not None
        else AuthContext(username=username, password=password, api_key=api_key, user_id=user_id)
    )
    token = _current_auth_context.set(resolved)
    try:
        yield resolved
    finally:
        _current_auth_context.reset(token)


def get_user_context() -> UserContext | None:
    """Return the active `UserContext` bound in the current execution context, if any."""
    return _current_user_context.get()


@contextmanager
def user_context(
    user: UserContext | None = None,
    *,
    user_id: str | None = None,
    username: str | None = None,
    session_name: str | None = None,
    session_description: str | None = None,
    client_id: str | None = None,
    extra: dict[str, Any] | None = None,
) -> Iterator[UserContext]:
    """Bind a `UserContext` to the current `contextvars` scope.

    Warning:
        Never hold `with user_context(...)` across a `yield` in an async generator (such as SSE streams):
        Python's `ContextVar.reset(token)` fails closed with `ValueError` (or risks cross-request context
        bleed) when resumed or closed in a different context. Scope `user_context(...)` tightly around
        individual non-yielding `await` calls instead.
    """
    if user is not None:
        resolved = user
    else:
        if not user_id:
            raise MissingConfigurationError("user_context requires user_id when UserContext is not passed.")
        resolved = UserContext(
            user_id=user_id,
            username=username,
            session_name=session_name,
            session_description=session_description,
            client_id=client_id,
            extra=extra or {},
        )
    token = _current_user_context.set(resolved)
    try:
        yield resolved
    finally:
        _current_user_context.reset(token)
