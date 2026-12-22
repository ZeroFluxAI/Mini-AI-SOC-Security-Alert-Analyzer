"""Small API-key authentication and role checks for local SOC deployments."""
import hmac
import os
from dataclasses import dataclass
from enum import StrEnum


class Role(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    COLLECTOR = "collector"
    ADMIN = "admin"


@dataclass(frozen=True)
class Principal:
    subject: str
    role: Role


class AuthenticationError(Exception):
    """Raised when a supplied API key is not configured."""


class AuthorizationError(Exception):
    """Raised when a principal lacks the required role."""


class ApiKeyAuthenticator:
    """Compare API keys in constant time; secrets are supplied outside source control."""

    def __init__(self, tokens: dict[str, str] | None = None) -> None:
        configured = tokens if tokens is not None else self._from_environment()
        self._tokens: tuple[tuple[bytes, Principal], ...] = tuple(
            (key.encode("utf-8"), Principal(subject=f"api-key-{index + 1}", role=Role(role)))
            for index, (key, role) in enumerate(configured.items())
            if len(key) >= 24
        )
        if len(self._tokens) != len(configured):
            raise ValueError("every API key must be at least 24 characters and use a supported role")

    @staticmethod
    def _from_environment() -> dict[str, str]:
        """Parse MINISOC_API_TOKENS as comma-separated key=role entries."""
        raw = os.getenv("MINISOC_API_TOKENS", "")
        configured: dict[str, str] = {}
        for item in raw.split(","):
            if not item.strip():
                continue
            key, separator, role = item.partition("=")
            if not separator or not key.strip() or not role.strip():
                raise ValueError("MINISOC_API_TOKENS entries must use key=role")
            configured[key.strip()] = role.strip().lower()
        return configured

    @property
    def configured(self) -> bool:
        return bool(self._tokens)

    def authenticate(self, token: str | None) -> Principal:
        if not token:
            raise AuthenticationError("missing API key")
        candidate = token.encode("utf-8")
        for expected, principal in self._tokens:
            if hmac.compare_digest(candidate, expected):
                return principal
        raise AuthenticationError("invalid API key")

    @staticmethod
    def require(principal: Principal, *roles: Role) -> None:
        if principal.role != Role.ADMIN and principal.role not in roles:
            raise AuthorizationError("insufficient role")
