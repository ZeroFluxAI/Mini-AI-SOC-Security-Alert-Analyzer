"""Safe, explicitly bounded Sigma-style rule subset evaluator.

This module intentionally supports only single-selection conditions and common scalar
field modifiers. It never evaluates Python or arbitrary Sigma condition expressions.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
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
    """Bounded safe YAML loader that rejects aliases and duplicate mapping keys."""

    MAX_NESTING_DEPTH = 32

    def __init__(self, stream) -> None:
        self._compose_depth = 0
        super().__init__(stream)

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ValueError("YAML aliases are not supported in imported rules")
        self._compose_depth += 1
        if self._compose_depth > self.MAX_NESTING_DEPTH:
            self._compose_depth -= 1
            raise ValueError("YAML rule nesting exceeds the configured limit")
        try:
            return super().compose_node(parent, index)
        finally:
            self._compose_depth -= 1


def _construct_unique_mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode) -> dict:
    loader.flatten_mapping(node)
    result: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        try:
            if key in result:
                raise ValueError(f"duplicate YAML key: {key}")
            result[key] = loader.construct_object(value_node, deep=True)
        except TypeError as exc:
            raise ValueError("YAML mapping keys must be hashable scalar values") from exc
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
    condition: str = Field(max_length=512)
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
            # The loader inherits SafeLoader and registers no unsafe Python-object constructors.\n            raw = yaml.load(document, Loader=_UniqueKeyLoader)  # nosec B506
        except (yaml.YAMLError, ValueError, TypeError, RecursionError) as exc:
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
                modifiers = field.split("|")[1:]
                if len(modifiers) > 2 or any(
                    modifier not in {
                        "contains", "startswith", "endswith", "cidr", "exists", "all"
                    }
                    for modifier in modifiers
                ):
                    raise ValueError("unsupported Sigma field modifier combination")
                base_modifiers = [modifier for modifier in modifiers if modifier != "all"]
                if len(base_modifiers) > 1 or (
                    "all" in modifiers and base_modifiers == ["exists"]
                ):
                    raise ValueError("unsupported Sigma field modifier combination")
                modifier = base_modifiers[0] if base_modifiers else ""
                values = expected if isinstance(expected, list) else [expected]
                if not values or any(
                    value is None or isinstance(value, (dict, list)) for value in values
                ):
                    raise ValueError("selection values must be non-null scalar values")
                if modifier == "exists" and (
                    len(values) != 1 or not isinstance(values[0], bool)
                ):
                    raise ValueError("exists modifier requires one boolean value")
                if modifier == "cidr":
                    if any(not isinstance(value, str) for value in values):
                        raise ValueError("cidr modifier values must be strings")
                    try:
                        for value in values:
                            ipaddress.ip_network(value, strict=False)
                    except ValueError as exc:
                        raise ValueError("cidr modifier contains an invalid network") from exc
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
    """Evaluate a bounded Sigma condition grammar without dynamic code execution."""

    def evaluate(self, rule: SigmaRule, events: list[SecurityEvent]) -> list[SigmaMatch]:
        condition_tree = self._parse_condition(rule)
        names = self._condition_names(condition_tree)
        matches: list[SigmaMatch] = []
        for event in events:
            if not self._logsource_matches(rule.logsource, event):
                continue
            results = {
                name: self._selection_matches(rule.selections[name], event)
                for name in names
            }
            if self._evaluate_condition(condition_tree, results):
                matches.append(SigmaMatch(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.level,
                    event_id=str(event.event_id),
                    tags=rule.tags,
                ))
        return matches

    @staticmethod
    def _tokenize_condition(condition: str) -> list[str]:
        pattern = re.compile(r"\s*(\(|\)|[0-9]+|[A-Za-z_][A-Za-z0-9_.-]*\*?)")
        tokens: list[str] = []
        position = 0
        while position < len(condition):
            match = pattern.match(condition, position)
            if match is None:
                raise ValueError("unsupported Sigma condition syntax")
            tokens.append(match.group(1))
            position = match.end()
            if len(tokens) > 128:
                raise ValueError("Sigma condition contains too many tokens")
        if not tokens:
            raise ValueError("Sigma condition must not be empty")
        return tokens

    @classmethod
    def _parse_condition(cls, rule: SigmaRule) -> tuple:
        tokens = cls._tokenize_condition(rule.condition)
        position = 0

        def peek() -> str | None:
            return tokens[position] if position < len(tokens) else None

        def take() -> str:
            nonlocal position
            if position >= len(tokens):
                raise ValueError("incomplete Sigma condition")
            token = tokens[position]
            position += 1
            return token

        def parse_primary() -> tuple:
            token = take()
            folded = token.casefold()
            if token == "(":
                expression = parse_or()
                if take() != ")":
                    raise ValueError("unbalanced Sigma condition parentheses")
                return expression
            if folded == "all" or token.isdigit():
                if take().casefold() != "of":
                    raise ValueError("expected 'of' in Sigma threshold condition")
                pattern = take()
                if pattern.casefold() == "them":
                    selected = list(rule.selections)
                elif pattern.endswith("*"):
                    prefix = pattern[:-1]
                    selected = [
                        name for name in rule.selections if name.startswith(prefix)
                    ]
                elif pattern in rule.selections:
                    selected = [pattern]
                else:
                    selected = []
                if not selected:
                    raise ValueError("Sigma condition references no known selections")
                required = len(selected) if folded == "all" else int(token)
                if required < 1 or required > len(selected):
                    raise ValueError("Sigma threshold exceeds the number of selections")
                return ("threshold", required, tuple(selected))
            if token not in rule.selections:
                raise ValueError(f"unknown Sigma selection in condition: {token}")
            return ("selection", token)

        def parse_unary() -> tuple:
            if (peek() or "").casefold() == "not":
                take()
                return ("not", parse_unary())
            return parse_primary()

        def parse_and() -> tuple:
            expression = parse_unary()
            while (peek() or "").casefold() == "and":
                take()
                expression = ("and", expression, parse_unary())
            return expression

        def parse_or() -> tuple:
            expression = parse_and()
            while (peek() or "").casefold() == "or":
                take()
                expression = ("or", expression, parse_and())
            return expression

        tree = parse_or()
        if position != len(tokens):
            raise ValueError("unsupported trailing Sigma condition tokens")
        return tree

    @classmethod
    def _selected_names(cls, rule: SigmaRule) -> list[str]:
        return sorted(cls._condition_names(cls._parse_condition(rule)))

    @staticmethod
    def _condition_names(tree: tuple) -> set[str]:
        kind = tree[0]
        if kind == "selection":
            return {tree[1]}
        if kind == "threshold":
            return set(tree[2])
        if kind == "not":
            return SigmaRuleEngine._condition_names(tree[1])
        return (
            SigmaRuleEngine._condition_names(tree[1])
            | SigmaRuleEngine._condition_names(tree[2])
        )

    @staticmethod
    def _evaluate_condition(tree: tuple, results: dict[str, bool]) -> bool:
        kind = tree[0]
        if kind == "selection":
            return results[tree[1]]
        if kind == "threshold":
            return sum(results[name] for name in tree[2]) >= tree[1]
        if kind == "not":
            return not SigmaRuleEngine._evaluate_condition(tree[1], results)
        if kind == "and":
            return (
                SigmaRuleEngine._evaluate_condition(tree[1], results)
                and SigmaRuleEngine._evaluate_condition(tree[2], results)
            )
        return (
            SigmaRuleEngine._evaluate_condition(tree[1], results)
            or SigmaRuleEngine._evaluate_condition(tree[2], results)
        )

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
            parts = expression.split("|")
            field = parts[0]
            modifiers = parts[1:]
            require_all = "all" in modifiers
            base_modifier = next(
                (modifier for modifier in modifiers if modifier != "all"), ""
            )
            actual = cls._field_value(field, event)
            values = expected if isinstance(expected, list) else [expected]
            if require_all:
                matched = all(
                    cls._value_matches(actual, value, base_modifier) for value in values
                )
            else:
                matched = any(
                    cls._value_matches(actual, value, base_modifier) for value in values
                )
            if not matched:
                return False
        return True

    @staticmethod
    def _value_matches(actual: Any, expected: Any, modifier: str) -> bool:
        if modifier == "exists":
            return (actual is not None) is expected
        if modifier == "cidr":
            if not isinstance(actual, str) or not isinstance(expected, str):
                return False
            try:
                return ipaddress.ip_address(actual) in ipaddress.ip_network(
                    expected, strict=False
                )
            except ValueError:
                return False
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
