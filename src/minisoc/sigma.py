"""Safe, explicitly bounded Sigma-style rule subset evaluator.

This module intentionally supports only single-selection conditions and common scalar
field modifiers. It never evaluates Python or arbitrary Sigma condition expressions.
"""
from __future__ import annotations

import hashlib
from typing import Any

import yaml
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from minisoc.models import SecurityEvent, Severity


_MAX_RULE_BYTES = 65_536
_ALLOWED_TOP_LEVEL = {
    "title", "id", "status", "description", "author", "date", "logsource",
    "detection", "level", "tags", "references", "falsepositives",
}
_LEVELS = {
    "informational": Severity.INFO,
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


class _UniqueKeyLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate mapping keys."""


def _construct_unique_mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode) -> dict:
    loader.flatten_mapping(node)
    result: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in result:
            raise ValueError(f"duplicate YAML key: {key}")
        result[key] = loader.construct_object(value_node, deep=True)
    return result


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


class SigmaRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    description: str = Field(default="", max_length=4000)
    level: Severity = Severity.MEDIUM
    logsource: dict[str, str] = Field(default_factory=dict)
    selections: dict[str, dict[str, Any]]
    condition: str
    tags: list[str] = Field(default_factory=list, max_length=128)

    @field_validator("rule_id", "title")
    @classmethod
    def normalize_required(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("rule identity and title must not be blank")
        return value


class SigmaRuleImport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    document: str = Field(min_length=1, max_length=_MAX_RULE_BYTES)


class SigmaRuleRecord(BaseModel):
    rule: SigmaRule
    enabled: bool = True
    version: int = 1
    updated_by: str
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class SigmaRuleStateUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    expected_version: int = Field(ge=1)


class SigmaMatch(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    event_id: str
    tags: list[str] = Field(default_factory=list)


class SigmaRuleParser:
    """Parse a bounded YAML subset with safe loading and explicit condition support."""

    def parse(self, document: str) -> SigmaRule:
        if not isinstance(document, str) or not document.strip():
            raise ValueError("rule document must be non-empty YAML text")
        if len(document.encode("utf-8")) > _MAX_RULE_BYTES:
            raise ValueError("rule document exceeds 65536 bytes")
        try:
            raw = yaml.load(document, Loader=_UniqueKeyLoader)
        except (yaml.YAMLError, ValueError) as exc:
            raise ValueError(f"invalid Sigma YAML: {exc}") from exc
        if not isinstance(raw, dict):
            raise ValueError("Sigma rule must be a YAML mapping")
        unknown = set(raw) - _ALLOWED_TOP_LEVEL
        if unknown:
            raise ValueError(f"unsupported Sigma fields: {', '.join(sorted(unknown))}")
        title = raw.get("title")
        if not isinstance(title, str) or not title.strip():
            raise ValueError("Sigma rule title is required")
        rule_status = raw.get("status", "")
        if not isinstance(rule_status, str):
            raise ValueError("Sigma rule status must be text")
        if rule_status.casefold() in {"deprecated", "unsupported"}:
            raise ValueError("deprecated or unsupported Sigma rules cannot be loaded")
        level_text = raw.get("level", "medium")
        if not isinstance(level_text, str):
            raise ValueError("Sigma severity level must be text")

        detection = raw.get("detection")
        if not isinstance(detection, dict) or "condition" not in detection:
            raise ValueError("detection must contain a condition")
        condition = detection["condition"]
        if not isinstance(condition, str):
            raise ValueError("only a single string condition is supported")
        selections = {
            key: value for key, value in detection.items() if key != "condition"
        }
        if not selections:
            raise ValueError("detection must contain at least one selection")
        for name, selection in selections.items():
            if not isinstance(name, str) or not isinstance(selection, dict) or not selection:
                raise ValueError("each selection must be a non-empty field mapping")
            for field, expected in selection.items():
                if not isinstance(field, str) or not field.strip():
                    raise ValueError("selection field names must be non-empty strings")
                if field.count("|") > 1:
                    raise ValueError("only one Sigma field modifier is supported")
                modifier = field.rsplit("|", 1)[-1] if "|" in field else ""
                if modifier and modifier not in {"contains", "startswith", "endswith"}:
                    raise ValueError(f"unsupported Sigma field modifier: {modifier}")
                values = expected if isinstance(expected, list) else [expected]
                if not values or any(
                    value is None or isinstance(value, (dict, list)) for value in values
                ):
                    raise ValueError("selection values must be non-null scalar values")
        logsource = raw.get("logsource", {})
        if not isinstance(logsource, dict) or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in logsource.items()
        ):
            raise ValueError("logsource must be a string-to-string mapping")
        tags = raw.get("tags", [])
        if not isinstance(tags, list) or any(not isinstance(tag, str) for tag in tags):
            raise ValueError("tags must be a list of strings")
        try:
            severity = _LEVELS[level_text.casefold()]
        except KeyError as exc:
            raise ValueError("unsupported Sigma severity level") from exc
        rule_id = raw.get("id")
        if not isinstance(rule_id, str) or not rule_id.strip():
            # Sigma IDs are normally UUIDs; deterministic fallback keeps local imports stable.
            rule_id = hashlib.sha256(title.encode("utf-8")).hexdigest()[:32]
        rule = SigmaRule(
            rule_id=rule_id,
            title=title,
            description=raw.get("description", ""),
            level=severity,
            logsource=logsource,
            selections=selections,
            condition=condition.strip(),
            tags=tags,
        )
        SigmaRuleEngine._selected_names(rule)
        return rule


class SigmaRuleEngine:
    """Evaluate the supported Sigma subset without dynamic code execution."""

    def evaluate(self, rule: SigmaRule, events: list[SecurityEvent]) -> list[SigmaMatch]:
        names = self._selected_names(rule)
        matches: list[SigmaMatch] = []
        for event in events:
            if not self._logsource_matches(rule.logsource, event):
                continue
            results = [
                self._selection_matches(rule.selections[name], event) for name in names
            ]
            condition = rule.condition.casefold()
            matched = all(results) if condition.startswith("all of ") else any(results)
            if matched:
                matches.append(SigmaMatch(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.level,
                    event_id=str(event.event_id),
                    tags=rule.tags,
                ))
        return matches

    @staticmethod
    def _selected_names(rule: SigmaRule) -> list[str]:
        condition = rule.condition
        if condition in rule.selections:
            return [condition]
        if condition == "1 of them":
            return list(rule.selections)
        if condition == "all of them":
            return list(rule.selections)
        if condition.startswith("1 of ") or condition.startswith("all of "):
            pattern = condition.split(" of ", 1)[1]
            if not pattern.endswith("*"):
                raise ValueError("Sigma wildcard conditions must end with '*'")
            prefix = pattern[:-1]
            names = [name for name in rule.selections if name.startswith(prefix)]
            if names:
                return names
        raise ValueError("unsupported Sigma condition; use selection, 1 of them or all of <prefix>*")

    @staticmethod
    def _logsource_matches(logsource: dict[str, str], event: SecurityEvent) -> bool:
        for key, expected in logsource.items():
            if key == "category":
                actual = event.source_type
            elif key in {"product", "service"}:
                actual = event.raw.get(key)
            else:
                return False
            if not isinstance(actual, str) or actual.casefold() != expected.casefold():
                return False
        return True

    @staticmethod
    def _field_value(field: str, event: SecurityEvent) -> Any:
        path = field.split(".")
        root: dict[str, Any] = event.model_dump(mode="python")
        if path[0] == "raw":
            current: Any = event.raw
            path = path[1:]
        else:
            current = root
        for part in path:
            if not isinstance(current, dict) or part not in current:
                return None
            current = current[part]
        return current

    @classmethod
    def _selection_matches(cls, selection: dict[str, Any], event: SecurityEvent) -> bool:
        for expression, expected in selection.items():
            field, _, modifier = expression.partition("|")
            actual = cls._field_value(field, event)
            values = expected if isinstance(expected, list) else [expected]
            if not any(cls._value_matches(actual, value, modifier) for value in values):
                return False
        return True

    @staticmethod
    def _value_matches(actual: Any, expected: Any, modifier: str) -> bool:
        if modifier:
            if not isinstance(actual, str) or not isinstance(expected, str):
                return False
            left, right = actual.casefold(), expected.casefold()
            if modifier == "contains":
                return right in left
            if modifier == "startswith":
                return left.startswith(right)
            return left.endswith(right)
        if isinstance(actual, str) and isinstance(expected, str):
            return actual.casefold() == expected.casefold()
        return actual == expected
