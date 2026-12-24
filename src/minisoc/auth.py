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
        parsed: list[tuple[bytes, Principal]] = []
        for index, (key, identity) in enumerate(configured.items()):
            role_text, separator, subject = identity.partition(":")
            role = Role(role_text.strip().lower())
            subject = subject.strip() if separator else f"api-key-{index + 1}"
            if not subject or len(subject) > 128:
                raise ValueError("API key subjects must contain 1 to 128 characters")
            if len(key) < 24:
                raise ValueError("every API key must be at least 24 characters")
            parsed.append((key.encode("utf-8"), Principal(subject=subject, role=role)))
        self._tokens = tuple(parsed)
        if len(self._tokens) != len(configured):
            raise ValueError("every API key must be at least 24 characters and use a supported role")

    @staticmethod
    def _from_environment() -> dict[str, str]:
        """Parse comma-separated key=role[:subject] entries from the environment."""
        raw = os.getenv("MINISOC_API_TOKENS", "")
        configured: dict[str, str] = {}
        for item in raw.split(","):
            if not item.strip():
                continue
            key, separator, role = item.partition("=")
            if not separator or not key.strip() or not role.strip():
                raise ValueError("MINISOC_API_TOKENS entries must use key=role")
            normalized_key = key.strip()
            if normalized_key in configured:
                raise ValueError("MINISOC_API_TOKENS contains a duplicate API key")
            configured[normalized_key] = role.strip()
        return configured

    @property
    def configured(self) -> bool:
        return bool(self._tokens)

    def authenticate(self, token: str | None) -> Principal:
        if not token:
            raise AuthenticationError("missing API key")
        candidate = token.encode("utf-8")
        matched: Principal | None = None
        for expected, principal in self._tokens:
            if hmac.compare_digest(candidate, expected):
                matched = principal
        if matched is None:
            raise AuthenticationError("invalid API key")
        return matched

    @staticmethod
    def require(principal: Principal, *roles: Role) -> None:
        if principal.role != Role.ADMIN and principal.role not in roles:
            raise AuthorizationError("insufficient role")
