"""Validated IT/OT asset inventory contract."""
import ipaddress
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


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
    zone: str | None = Field(default=None, max_length=80)
    network_segment: str | None = Field(default=None, max_length=160)
    manufacturer: str | None = Field(default=None, max_length=160)
    model: str | None = Field(default=None, max_length=160)
    protocols: list[str] = Field(default_factory=list, max_length=32)
    tags: list[str] = Field(default_factory=list, max_length=64)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    version: int = Field(default=1, ge=1)

    @field_validator("name", "asset_type")
    @classmethod
    def required_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("value must not be blank")
        return value

    @field_validator("hostname", "site", "owner", "zone", "network_segment", "manufacturer", "model")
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

    @field_validator("protocols")
    @classmethod
    def validate_protocols(cls, values: list[str]) -> list[str]:
        normalized = [value.strip() for value in values]
        if any(not value or len(value) > 64 for value in normalized):
            raise ValueError("protocols must be non-blank and at most 64 characters")
        return list(dict.fromkeys(normalized))

    @field_validator("tags")
    @classmethod
    def validate_tags(cls, values: list[str]) -> list[str]:
        normalized = [value.strip() for value in values]
        if any(not value or len(value) > 128 for value in normalized):
            raise ValueError("tags must be non-blank and at most 128 characters")
        return normalized

    @field_validator("created_at", "updated_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("asset timestamps must include a timezone")
        return value


class AssetCreate(BaseModel):
    """Client-controlled asset fields; server owns IDs, timestamps and versions."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=160)
    asset_type: str = Field(min_length=1, max_length=64)
    environment: Literal["it", "ot", "hybrid", "other"] = "it"
    criticality: Literal["low", "medium", "high", "critical"] = "medium"
    hostname: str | None = Field(default=None, max_length=255)
    ip_addresses: list[str] = Field(default_factory=list, max_length=64)
    site: str | None = Field(default=None, max_length=160)
    owner: str | None = Field(default=None, max_length=160)
    zone: str | None = Field(default=None, max_length=80)
    network_segment: str | None = Field(default=None, max_length=160)
    manufacturer: str | None = Field(default=None, max_length=160)
    model: str | None = Field(default=None, max_length=160)
    protocols: list[str] = Field(default_factory=list, max_length=32)
    tags: list[str] = Field(default_factory=list, max_length=64)


class AssetUpdate(BaseModel):
    """Optimistic asset inventory update; nullable fields can be cleared explicitly."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=160)
    asset_type: str | None = Field(default=None, min_length=1, max_length=64)
    environment: Literal["it", "ot", "hybrid", "other"] | None = None
    criticality: Literal["low", "medium", "high", "critical"] | None = None
    hostname: str | None = Field(default=None, max_length=255)
    ip_addresses: list[str] | None = Field(default=None, max_length=64)
    site: str | None = Field(default=None, max_length=160)
    owner: str | None = Field(default=None, max_length=160)
    zone: str | None = Field(default=None, max_length=80)
    network_segment: str | None = Field(default=None, max_length=160)
    manufacturer: str | None = Field(default=None, max_length=160)
    model: str | None = Field(default=None, max_length=160)
    protocols: list[str] | None = Field(default=None, max_length=32)
    tags: list[str] | None = Field(default=None, max_length=64)
    expected_version: int = Field(ge=1)

    @model_validator(mode="after")
    def validate_patch(self) -> "AssetUpdate":
        changes = self.model_fields_set.intersection({
            "name", "asset_type", "environment", "criticality", "hostname",
            "ip_addresses", "site", "owner", "zone", "network_segment",
            "manufacturer", "model", "protocols", "tags",
        })
        if not changes:
            raise ValueError("at least one asset field must be updated")
        for field in ("name", "asset_type", "environment", "criticality", "ip_addresses", "protocols", "tags"):
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(f"{field} cannot be null")
        return self
