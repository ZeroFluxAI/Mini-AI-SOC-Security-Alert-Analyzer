"""Report safe TruffleHog finding metadata without printing candidate secrets."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def _finding_key(event: dict[str, Any]) -> tuple[str, str, str, str]:
    source_metadata = event.get("SourceMetadata")
    if not isinstance(source_metadata, dict):
        raise ValueError("finding is missing SourceMetadata")
    data = source_metadata.get("Data")
    if not isinstance(data, dict):
        raise ValueError("finding is missing source metadata Data")
    git = data.get("Git")
    if not isinstance(git, dict):
        raise ValueError("finding is missing Git source metadata")

    commit = git.get("commit")
    file_path = git.get("file")
    line = git.get("line")
    detector = event.get("DetectorName")
    if not all(isinstance(value, (str, int)) for value in (commit, file_path, line, detector)):
        raise ValueError("finding is missing commit, file, line or detector metadata")
    return str(commit), str(file_path), str(line), str(detector)


def _load_allowlist(path: Path) -> dict[tuple[str, str, str, str], dict[str, Any]]:
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("schema_version") != 1:
        raise ValueError("unsupported TruffleHog allowlist schema")
    entries = document.get("entries")
    if not isinstance(entries, list):
        raise ValueError("TruffleHog allowlist entries must be a list")

    allowlist: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("TruffleHog allowlist entry must be an object")
        key = (
            str(entry.get("commit", "")),
            str(entry.get("file", "")),
            str(entry.get("line", "")),
            str(entry.get("detector", "")),
        )
        reason = entry.get("reason")
        if (
            not all(key)
            or entry.get("verified") is not False
            or not isinstance(reason, str)
            or len(reason.strip()) < 40
        ):
            raise ValueError("allowlist entries require an exact unverified fingerprint and reason")
        if key in allowlist:
            raise ValueError("duplicate TruffleHog allowlist fingerprint")
        allowlist[key] = entry
    return allowlist


def summarize_findings(report_path: Path, allowlist_path: Path) -> tuple[int, int]:
    """Return (unapproved_count, parsed_count), emitting metadata only."""
    allowlist = _load_allowlist(allowlist_path)
    unapproved = 0
    parsed = 0

    with report_path.open(encoding="utf-8") as report:
        for line_number, line in enumerate(report, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError("finding JSON must be an object")
                key = _finding_key(event)
            except (json.JSONDecodeError, ValueError) as exc:
                print(
                    json.dumps({
                        "status": "unreviewable",
                        "report_line": line_number,
                        "error": str(exc),
                    }),
                    file=sys.stderr,
                )
                unapproved += 1
                continue

            parsed += 1
            verified = event.get("Verified") is True
            approved = (
                not verified
                and key in allowlist
                and allowlist[key].get("verified") is False
            )
            source = event["SourceMetadata"]["Data"]["Git"]
            metadata = {
                "commit": key[0],
                "detector": key[3],
                "file": key[1],
                "line": key[2],
                "verified": verified,
                "status": "allowlisted_test_fixture" if approved else "unapproved",
            }
            print(json.dumps(metadata, sort_keys=True))
            if not approved:
                unapproved += 1

    return unapproved, parsed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--allowlist", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        unapproved, parsed = summarize_findings(args.report, args.allowlist)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"TruffleHog report processing failed: {exc}", file=sys.stderr)
        return 2

    if unapproved:
        print(
            f"TruffleHog gate failed: {unapproved} unapproved/unverified finding(s) "
            f"among {parsed} parsed result(s). Candidate values were not printed.",
            file=sys.stderr,
        )
        return 1
    print(
        f"TruffleHog gate passed: {parsed} result(s), all matched exact documented "
        "unverified test-fixture exceptions. Candidate values were not printed."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
