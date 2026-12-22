"""Collector enrollment and credential lifecycle contracts."""
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


class CollectorCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=160)
    site: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=500)

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("collector name must not be blank")
        return normalized


class CollectorRecord(BaseModel):
    collector_id: UUID
    subject: str
    name: str
    site: str | None = None
    description: str | None = None
    status: Literal["active", "revoked"]
    created_at: datetime
    last_seen_at: datetime | None = None


class CollectorEnrollment(BaseModel):
    collector: CollectorRecord
    token: str = Field(min_length=40, max_length=128)
