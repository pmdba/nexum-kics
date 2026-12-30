#!/usr/bin/env python3
"""Exercise the GCP firewall review queries in the pinned KICS image."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)

CASES = {
    "terraform": {
        "id": "42ba38a3-0a52-4ede-9f86-f3e3e760e949",
        "platform": "Terraform",
        "expected": {
            "positive.tf": (1, "Logging is explicitly disabled"),
            "egress.tf": (1, "Logging is explicitly disabled"),
            "unknown_disabled.tf": (1, "Logging is explicitly disabled"),
            "missing.tf": (1, "Logging is not declared; effective state is unknown"),
            "unknown.tf": (1, "Logging configuration is unresolved"),
            "dynamic.tf": (1, "Logging configuration is unresolved"),
            "explicit_null.tf": (1, "Logging configuration is unresolved"),
        },
        "files": 10,
    },
    "ansible": {
        "id": "6ca4dba2-7c6b-46c5-b49d-d20e3460e4bf",
        "platform": "Ansible",
        "expected": {
            "positive.yaml": (3, "Logging is explicitly disabled"),
            "egress.yaml": (3, "Logging is explicitly disabled"),
            "short_name.yaml": (3, "Logging is explicitly disabled"),
            "unknown_state.yaml": (3, "Logging is explicitly disabled"),
            "unknown_disabled.yaml": (3, "Logging is explicitly disabled"),
            "unnamed.yaml": (5, "Logging is explicitly disabled"),
            "multiple.yaml": ((5, 9), "Logging is explicitly disabled"),
            "missing.yaml": (3, "Logging is not declared; effective state is unknown"),
            "unknown.yaml": (3, "Logging configuration is unresolved"),
            "explicit_null.yaml": (3, "Logging configuration is unresolved"),
        },
        "files": 13,
    },
}


def run_case(technology, case):
    with tempfile.TemporaryDirectory(prefix="kics-firewall-test-") as output:
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", f"/queries/{technology}/gcp/firewall_rule_logging_review/test",
            "-q", f"/queries/{technology}/gcp/firewall_rule_logging_review",
            "-t", case["platform"],
            "-o", "/output",
            "--report-formats", "json",
            "--disable-secrets",
            "--ignore-on-exit", "results",
            "--no-progress",
            "--ci",
        ]
        completed = subprocess.run(command, capture_output=True, text=True)
        if completed.returncode:
            raise RuntimeError(
                f"{technology} KICS failed ({completed.returncode}):\n"
                f"{completed.stdout}\n{completed.stderr}"
            )
        report = json.loads((Path(output) / "results.json").read_text())

    assert report["kics_version"] == "v2.2.3", report["kics_version"]
    assert report["queries_total"] == 1, report["queries_total"]
    assert report["queries_failed_to_execute"] == 0, report
    assert report["files_failed_to_scan"] == 0, report
    assert report["files_parsed"] == case["files"], report["files_parsed"]
    expected_count = sum(
        len(line) if isinstance(line, tuple) else 1
        for line, _ in case["expected"].values()
    )
    assert report["total_counter"] == expected_count, report["total_counter"]
    assert len(report["queries"]) == 1, report["queries"]
    query = report["queries"][0]
    assert query["query_id"] == case["id"], query["query_id"]
    assert query["severity"] == "INFO", query["severity"]
    actual = {}
    for finding in query["files"]:
        filename = Path(finding["file_name"]).name
        actual.setdefault(filename, []).append((finding["line"], finding["actual_value"]))
    assert set(actual) == set(case["expected"]), (actual, case["expected"])
    for filename, (line, message) in case["expected"].items():
        expected_lines = list(line) if isinstance(line, tuple) else [line]
        assert sorted(item[0] for item in actual[filename]) == expected_lines, (filename, actual[filename])
        for _, actual_message in actual[filename]:
            assert actual_message.startswith(message), (filename, actual_message)
            assert "Other monitoring may exist" in actual_message, actual_message
            if filename.startswith("egress."):
                assert "direction=EGRESS" in actual_message, actual_message
            if filename.startswith("unknown_disabled."):
                assert "disabled=" in actual_message, actual_message
                assert "var.disabled" in actual_message or "is_disabled" in actual_message, actual_message

    expected_file = (
        ROOT / "queries" / technology / "gcp" / "firewall_rule_logging_review"
        / "test" / "positive_expected_result.json"
    )
    expected_positive = json.loads(expected_file.read_text())
    assert expected_positive == [{
        "queryName": query["query_name"],
        "severity": query["severity"],
        "line": actual[f"positive.{ 'tf' if technology == 'terraform' else 'yaml' }"][0][0],
        "fileName": f"positive.{ 'tf' if technology == 'terraform' else 'yaml' }",
    }], expected_positive
    print(f"{technology}: {report['files_parsed']} files, {expected_count} review findings")


if __name__ == "__main__":
    for technology, case in CASES.items():
        run_case(technology, case)
