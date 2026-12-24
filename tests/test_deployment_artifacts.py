from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_systemd_api_unit_is_loopback_only_and_hardened():
    unit = (ROOT / "deploy" / "minisoc.service").read_text(encoding="utf-8")
    assert "--host 127.0.0.1" in unit
    assert "NoNewPrivileges=true" in unit
    assert "ProtectSystem=strict" in unit
    assert "ProtectHome=true" in unit
    assert "ReadWritePaths=/var/lib/minisoc" in unit
    assert "CapabilityBoundingSet=" in unit


def test_environment_template_contains_placeholder_not_a_working_secret():
    env = (ROOT / "deploy" / "minisoc.env.example").read_text(encoding="utf-8")
    assert "REPLACE_WITH_A_UNIQUE_RANDOM_TOKEN" in env
    assert "MINISOC_AI_ENABLED=0" in env
    assert "MINISOC_DB_PATH=/var/lib/minisoc/minisoc.db" in env
