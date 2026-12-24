import importlib.util
import json
from pathlib import Path

_MODULE_PATH = Path(__file__).resolve().parents[1] / "tools" / "trufflehog_report.py"
_SPEC = importlib.util.spec_from_file_location("trufflehog_report", _MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MODULE)
summarize_findings = _MODULE.summarize_findings


def _finding(commit, file_path, line, *, verified=False):
    raw = "https://" + "dummy" + ":" + "secret" + "@example.invalid"
    return {
        "DetectorName": "URI",
        "Verified": verified,
        "Raw": raw,
        "RawV2": raw,
        "SourceMetadata": {
            "Data": {
                "Git": {
                    "commit": commit,
                    "file": file_path,
                    "line": line,
                }
            }
        },
    }


def _allowlist(tmp_path, entries):
    path = tmp_path / "allowlist.json"
    path.write_text(
        json.dumps({"schema_version": 1, "entries": entries}),
        encoding="utf-8",
    )
    return path


def _entry(commit, file_path, line):
    return {
        "commit": commit,
        "file": file_path,
        "line": line,
        "detector": "URI",
        "verified": False,
        "reason": (
            "Historical negative-test fixture contains a deliberately invalid credential-like "
            "URL; the current source no longer includes the literal URI."
        ),
    }


def test_only_exact_historical_unverified_fixture_is_allowlisted(tmp_path, capsys):
    commit = "a" * 40
    file_path = "tests/test_ai_advisor.py"
    line = 39
    report = tmp_path / "report.jsonl"
    report.write_text(
        json.dumps(_finding(commit, file_path, line)) + "\n",
        encoding="utf-8",
    )
    allowlist = _allowlist(tmp_path, [_entry(commit, file_path, line)])

    unapproved, parsed = summarize_findings(report, allowlist)
    output = capsys.readouterr().out

    assert (unapproved, parsed) == (0, 1)
    assert "allowlisted_test_fixture" in output
    assert "dummy:secret" not in output
    assert "https://" not in output


def test_new_unverified_uri_is_not_allowlisted(tmp_path, capsys):
    report = tmp_path / "report.jsonl"
    report.write_text(
        json.dumps(_finding("b" * 40, "src/minisoc/api.py", 12)) + "\n",
        encoding="utf-8",
    )
    allowlist = _allowlist(tmp_path, [])

    unapproved, parsed = summarize_findings(report, allowlist)
    output = capsys.readouterr().out

    assert (unapproved, parsed) == (1, 1)
    assert '"status": "unapproved"' in output
    assert "dummy:secret" not in output


def test_verified_finding_is_never_allowlisted(tmp_path):
    commit = "c" * 40
    file_path = "tests/test_ai_advisor.py"
    line = 39
    report = tmp_path / "report.jsonl"
    report.write_text(
        json.dumps(_finding(commit, file_path, line, verified=True)) + "\n",
        encoding="utf-8",
    )
    allowlist = _allowlist(tmp_path, [_entry(commit, file_path, line)])

    unapproved, parsed = summarize_findings(report, allowlist)
    assert (unapproved, parsed) == (1, 1)


def test_malformed_report_line_fails_closed(tmp_path, capsys):
    report = tmp_path / "report.jsonl"
    report.write_text("not-json\n", encoding="utf-8")
    allowlist = _allowlist(tmp_path, [])

    unapproved, parsed = summarize_findings(report, allowlist)
    assert (unapproved, parsed) == (1, 0)
    assert "unreviewable" in capsys.readouterr().err
