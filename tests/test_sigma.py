import pytest

from minisoc.models import SecurityEvent
from minisoc.sigma import SigmaRuleEngine, SigmaRuleParser


RULE = """
title: Failed SSH authentication
id: 8e5c7b9a-1111-4444-8888-abcdefabcdef
status: test
description: Detect failed SSH authentication messages.
logsource:
  category: syslog
detection:
  selection:
    event_type: authentication.failed
    raw.app: sshd
    message|contains: failed password
  condition: selection
level: high
tags:
  - attack.credential_access
"""


def make_event(**changes):
    values = {
        "source": "edge-gateway-01",
        "source_type": "syslog",
        "event_type": "authentication.failed",
        "host": "linux-01",
        "message": "Failed password for root",
        "raw": {"app": "sshd"},
    }
    values.update(changes)
    return SecurityEvent(**values)


def test_sigma_rule_parses_and_matches_supported_fields():
    rule = SigmaRuleParser().parse(RULE)
    matches = SigmaRuleEngine().evaluate(rule, [make_event()])
    assert len(matches) == 1
    assert matches[0].rule_id == "8e5c7b9a-1111-4444-8888-abcdefabcdef"
    assert matches[0].severity.value == "high"
    assert matches[0].tags == ["attack.credential_access"]


def test_sigma_rule_does_not_match_other_logsource_or_event():
    rule = SigmaRuleParser().parse(RULE)
    assert SigmaRuleEngine().evaluate(
        rule, [make_event(source_type="windows", event_type="process.started")]
    ) == []


def test_sigma_wildcard_all_of_condition_requires_each_selection():
    document = """
title: SSH failure with host context
id: sigma-test-02
logsource:
  category: syslog
detection:
  selection_event:
    event_type: authentication.failed
  selection_message:
    message|contains: failed password
  condition: all of selection_*
"""
    rule = SigmaRuleParser().parse(document)
    assert len(SigmaRuleEngine().evaluate(rule, [make_event()])) == 1
    assert SigmaRuleEngine().evaluate(
        rule, [make_event(message="Connection accepted")]
    ) == []


def test_sigma_one_of_condition_matches_any_selection():
    document = """
title: Authentication-related syslog
id: sigma-test-03
logsource:
  category: syslog
detection:
  selection_auth:
    event_type: authentication.failed
  selection_sshd:
    raw.app: sshd
  condition: 1 of selection_*
"""
    rule = SigmaRuleParser().parse(document)
    assert len(SigmaRuleEngine().evaluate(
        rule, [make_event(event_type="syslog.message", message="ordinary message")]
    )) == 1


def test_sigma_parser_rejects_duplicate_yaml_keys_and_unsupported_modifiers():
    duplicate = """
title: First
title: Second
detection:
  selection:
    event_type: authentication.failed
  condition: selection
"""
    with pytest.raises(ValueError, match="duplicate YAML key"):
        SigmaRuleParser().parse(duplicate)

    unsupported = RULE.replace("message|contains", "message|regex")
    with pytest.raises(ValueError, match="unsupported Sigma field modifier"):
        SigmaRuleParser().parse(unsupported)


def test_sigma_parser_rejects_unsafe_or_unsupported_conditions():
    unsafe = RULE.replace("condition: selection", "condition: __import__('os').system('id')")
    with pytest.raises(ValueError, match="unsupported Sigma condition"):
        rule = SigmaRuleParser().parse(unsafe)
        SigmaRuleEngine().evaluate(rule, [make_event()])


def test_sigma_parser_rejects_oversized_and_invalid_documents():
    parser = SigmaRuleParser()
    with pytest.raises(ValueError, match="exceeds"):
        parser.parse("x" * 65_537)
    with pytest.raises(ValueError, match="title is required"):
        parser.parse("detection:\n  selection:\n    x: y\n  condition: selection")


def test_sigma_rule_api_import_evaluate_and_persist_alerts():
    from fastapi.testclient import TestClient

    from minisoc.api import create_app
    from minisoc.store import EventStore

    analyst_key = "n" * 32
    viewer_key = "v" * 32
    store = EventStore(":memory:")
    event = make_event()
    store.add(event)
    with TestClient(create_app(
        store, {analyst_key: "analyst:soc-analyst", viewer_key: "viewer:auditor"}
    )) as client:
        imported = client.post(
            "/api/v1/rules/import",
            json={"document": RULE},
            headers={"X-SOC-Token": analyst_key},
        )
        assert imported.status_code == 200
        assert imported.json()["version"] == 1
        rule_id = imported.json()["rule"]["rule_id"]

        denied = client.post(
            "/api/v1/rules/import", json={"document": RULE},
            headers={"X-SOC-Token": viewer_key},
        )
        assert denied.status_code == 403

        matches = client.post(
            f"/api/v1/rules/{rule_id}/evaluate",
            headers={"X-SOC-Token": analyst_key},
        )
        assert matches.status_code == 200
        assert len(matches.json()) == 1
        assert client.get(
            "/api/v1/alerts", headers={"X-SOC-Token": viewer_key}
        ).json()[0]["alert"]["rule_id"] == rule_id

        disabled = client.patch(
            f"/api/v1/rules/{rule_id}",
            json={"enabled": False, "expected_version": 1},
            headers={"X-SOC-Token": analyst_key},
        )
        assert disabled.status_code == 200
        assert disabled.json()["enabled"] is False
        assert client.post(
            f"/api/v1/rules/{rule_id}/evaluate",
            headers={"X-SOC-Token": analyst_key},
        ).status_code == 409


def test_sigma_rule_registry_rejects_stale_updates():
    from minisoc.store import EventStore
    from minisoc.sigma import SigmaRuleStateUpdate

    store = EventStore(":memory:")
    rule = SigmaRuleParser().parse(RULE)
    assert store.upsert_sigma_rule(rule, "analyst-1").version == 1
    changed = store.set_sigma_rule_enabled(
        rule.rule_id, SigmaRuleStateUpdate(enabled=False, expected_version=1), "analyst-1"
    )
    assert changed is not None and changed.version == 2
    assert store.set_sigma_rule_enabled(
        rule.rule_id, SigmaRuleStateUpdate(enabled=True, expected_version=1), "analyst-1"
    ) is None


def test_sigma_parser_rejects_multiple_field_modifiers():
    malformed = RULE.replace("message|contains", "message|endswith|contains")
    with pytest.raises(ValueError, match="unsupported Sigma field modifier combination"):
        SigmaRuleParser().parse(malformed)


def test_sigma_boolean_and_not_conditions_use_safe_precedence():
    document = """
title: Authentication failure excluding success
id: sigma-boolean-01
logsource:
  category: syslog
detection:
  selection_auth:
    event_type: authentication.failed
  selection_host:
    raw.app: sshd
  selection_allow:
    event_type: authentication.succeeded
  condition: (selection_auth or selection_host) and not selection_allow
"""
    rule = SigmaRuleParser().parse(document)
    assert len(SigmaRuleEngine().evaluate(rule, [make_event()])) == 1
    assert SigmaRuleEngine().evaluate(
        rule, [make_event(event_type="authentication.succeeded")]
    ) == []


def test_sigma_numeric_threshold_condition():
    document = """
title: Two indicators required
id: sigma-threshold-02
logsource:
  category: syslog
detection:
  selection_auth:
    event_type: authentication.failed
  selection_host:
    raw.app: sshd
  selection_message:
    message|contains: failed password
  condition: 2 of selection_*
"""
    rule = SigmaRuleParser().parse(document)
    assert len(SigmaRuleEngine().evaluate(rule, [make_event()])) == 1
    assert SigmaRuleEngine().evaluate(
        rule, [make_event(event_type="syslog.message", message="unrelated")]
    ) == []


def test_sigma_condition_rejects_unknown_names_and_impossible_thresholds():
    unknown = RULE.replace("condition: selection", "condition: missing_selection")
    with pytest.raises(ValueError, match="unknown Sigma selection"):
        SigmaRuleParser().parse(unknown)

    impossible = RULE.replace(
        "condition: selection", "condition: 2 of selection"
    )
    with pytest.raises(ValueError, match="threshold exceeds"):
        SigmaRuleParser().parse(impossible)


def test_sigma_cidr_exists_and_all_value_modifiers():
    document = """
title: SSH network and message indicators
id: sigma-modifier-04
logsource:
  category: syslog
detection:
  selection:
    raw.source_ip|cidr: 192.0.2.0/24
    host|exists: true
    message|contains|all:
      - failed
      - password
  condition: selection
"""
    rule = SigmaRuleParser().parse(document)
    assert len(SigmaRuleEngine().evaluate(
        rule, [make_event(raw={"app": "sshd", "source_ip": "192.0.2.25"})]
    )) == 1
    assert SigmaRuleEngine().evaluate(
        rule, [make_event(raw={"app": "sshd", "source_ip": "198.51.100.20"})]
    ) == []


def test_sigma_parser_rejects_invalid_cidr_and_exists_values():
    invalid_cidr = RULE.replace(
        "message|contains: failed password",
        "raw.source_ip|cidr: not-a-network",
    )
    with pytest.raises(ValueError, match="invalid network"):
        SigmaRuleParser().parse(invalid_cidr)

    invalid_exists = RULE.replace(
        "message|contains: failed password",
        'host|exists: "yes"',
    )
    with pytest.raises(ValueError, match="one boolean"):
        SigmaRuleParser().parse(invalid_exists)


def test_sigma_parser_rejects_yaml_aliases_and_excessive_nesting():
    alias_document = """
title: Alias rule
detection:
  selection:
    field: &shared value
    other_field: *shared
  condition: selection
"""
    with pytest.raises(ValueError, match="aliases are not supported"):
        SigmaRuleParser().parse(alias_document)

    nested = "[" * 40 + "value" + "]" * 40
    deep_document = (
        "title: Deep rule\ndetection:\n  selection:\n    field: "
        + nested
        + "\n  condition: selection\n"
    )
    with pytest.raises(ValueError, match="nesting exceeds"):
        SigmaRuleParser().parse(deep_document)


def test_sigma_parser_rejects_unhashable_yaml_mapping_keys():
    document = """
? [unhashable, mapping, key]
: value
"""
    with pytest.raises(ValueError, match="hashable scalar"):
        SigmaRuleParser().parse(document)
