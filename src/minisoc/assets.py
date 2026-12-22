"""Validated IT/OT asset inventory contract."""
import ipaddress
from datetime import datetime, timezone
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Asset(BaseModel):
    """Inventory record; OT assets are descriptive and never actively probed."""

    model_config = ConfigDict(extra="forbid")

    asset_id: UUID = Field(default_factory=uuid4)
    name: str = Field(min_length=1, max_length=160)
    asset_type: str = Field(min_length=1, max_length=64)
    environment: Literal["it", "ot", "hybrid", "other"] = "it"
    criticality: Literal["low", "medium", "high", "critical"] = "medium"
    hostname: str | None = Field(default=None, max_length=255)
    ip_addresses: list[str] = Field(default_factory=list, max_length=64)
    site: str | None = Field(default=None, max_length=160)
    owner: str | None = Field(default=None, max_length=160)
    tags: list[str] = Field(default_factory=list, max_length=64)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("name", "asset_type")
    @classmethod
    def required_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("value must not be blank")
        return value

    @field_validator("hostname", "site", "owner")
    @classmethod
    def optional_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("optional text fields must not be blank")
        return value

    @field_validator("ip_addresses")
    @classmethod
    def validate_addresses(cls, values: list[str]) -> list[str]:
        addresses = [str(ipaddress.ip_address(value.strip())) for value in values]
        if len(addresses) != len(set(addresses)):
            raise ValueError("IP addresses must be unique")
        return addresses

    @field_validator("tags")
    @classmethod
    def validate_tags(cls, values: list[str]) -> list[str]:
        normalized = [value.strip() for value in values]
        if any(not value or len(value) > 128 for value in normalized):
            raise ValueError("tags must be non-blank and at most 128 characters")
        return normalized

    @field_validator("created_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("created_at must include a timezone")
        return value
