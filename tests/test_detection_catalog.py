from minisoc.detection_catalog import get_detection_catalog_entry, list_detection_catalog


def test_catalog_is_stable_and_contains_analyst_quality_metadata():
    entries = list_detection_catalog()
    assert [entry.rule_id for entry in entries] == [
        "MINISOC-AUTH-001", "MINISOC-AUTH-002",
        "MINISOC-OT-001", "MINISOC-OT-LOG-001",
    ]
    for entry in entries:
        assert entry.version
        assert entry.prerequisites
        assert entry.evidence_requirements
        assert entry.false_positive_guidance
    assert entries[0].attack_techniques == ["T1110"]


def test_catalog_lookup_returns_none_for_unknown_rule():
    assert get_detection_catalog_entry("NOT-A-RULE") is None


def test_ot_catalog_entries_describe_existing_passive_rule_families():
    entries = {item.rule_id: item for item in list_detection_catalog()}
    assert "zone labels" in " ".join(entries["MINISOC-OT-001"].prerequisites)
    assert "event ID" in " ".join(entries["MINISOC-OT-LOG-001"].evidence_requirements)
    assert entries["MINISOC-OT-001"].attack_techniques == []
    assert entries["MINISOC-OT-LOG-001"].attack_techniques == []
