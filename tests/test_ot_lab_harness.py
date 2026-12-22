import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "ot_lab_harness.py"
SPEC = importlib.util.spec_from_file_location("ot_lab_harness", SCRIPT)
harness = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(harness)
run_validation = harness.run_validation


def test_controlled_ot_lab_recovery_and_replay_has_zero_loss():
    result = run_validation(records=24, batch_size=6, sensor_format="zeek")
    assert result["unexplained_loss"] == 0
    assert result["accepted_after_simulated_outage"] == 12
    assert result["duplicate_replay_count"] == 24
    assert result["persisted_records"] == 24


def test_controlled_ot_lab_suricata_adapter_path():
    result = run_validation(records=12, batch_size=4, sensor_format="suricata")
    assert result["unexplained_loss"] == 0
    assert result["persisted_records"] == 12
