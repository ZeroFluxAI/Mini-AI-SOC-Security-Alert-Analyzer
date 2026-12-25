"""Validated request contracts for analyst-triggered local AI workflows."""
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AnalystAIQuery(BaseModel):
    """A bounded question tied to explicitly selected event evidence."""

    model_config = ConfigDict(extra="forbid")

    question: str = Field(min_length=8, max_length=500)
    event_ids: list[UUID] = Field(min_length=1, max_length=20)

    @field_validator("question")
    @classmethod
    def normalize_question(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("question must not be blank")
        return value

    @field_validator("event_ids")
    @classmethod
    def require_unique_event_ids(cls, value: list[UUID]) -> list[UUID]:
        if len(set(value)) != len(value):
            raise ValueError("event_ids must be unique")
        return value
