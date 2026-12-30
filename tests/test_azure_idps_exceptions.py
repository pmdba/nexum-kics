#!/usr/bin/env python3
"""Exercise the Azure Firewall Policy IDPS exception review query."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "36b6352a-615f-4229-8815-40a2192ea633"
BYPASS = "Traffic bypass=declared; Off or Alert signature override=not detected; unresolved exceptions=no"
OVERRIDE = "Traffic bypass=not detected; Off or Alert signature override=declared; unresolved exceptions=no"
UNKNOWN = "Traffic bypass=not detected; Off or Alert signature override=not detected; unresolved exceptions=yes"
EXPECTED = {
    "positive.tf": [(1, BYPASS)],
    "override.tf": [(1, OVERRIDE)],
    "alert.tf": [(1, OVERRIDE)],
    "missing.tf": [(1, UNKNOWN)],
    "null.tf": [(1, UNKNOWN)],
    "unknown.tf": [(5, UNKNOWN)],
    "unsupported.tf": [(1, UNKNOWN)],
    "dynamic.tf": [(5, UNKNOWN)],
    "dynamic_overrides.tf": [(5, UNKNOWN)],
    "dynamic_outer.tf": [(5, UNKNOWN)],
    "mixed.tf": [(9, "Traffic bypass=declared; Off or Alert signature override=not detected; unresolved exceptions=yes")],
    "multiple.tf": [(1, BYPASS), (15, OVERRIDE)],
}


def scan(query_path):
    with tempfile.TemporaryDirectory(prefix="kics-azure-exceptions-") as output:
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/queries/terraform/azure/firewall_policy_idps_exception_review/test",
            "-q", query_path,
            "-t", "Terraform",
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
                f"KICS failed ({completed.returncode}):\n"
                f"{completed.stdout}\n{completed.stderr}"
            )
        return json.loads((Path(output) / "results.json").read_text())


def main():
    report = scan("/queries/terraform/azure/firewall_policy_idps_exception_review")

    assert report["kics_version"] == "v2.2.3", report["kics_version"]
    assert report["queries_total"] == 1, report
    assert report["queries_failed_to_execute"] == 0, report
    assert report["files_failed_to_scan"] == 0, report
    assert report["files_parsed"] == 15, report["files_parsed"]
    assert report["total_counter"] == sum(map(len, EXPECTED.values())), report
    assert len(report["queries"]) == 1, report["queries"]
    query = report["queries"][0]
    assert query["query_id"] == QUERY_ID, query
    assert query["severity"] == "INFO", query
    actual = {}
    for finding in query["files"]:
        filename = Path(finding["file_name"]).name
        actual.setdefault(filename, []).append((finding["line"], finding["actual_value"]))
    assert set(actual) == set(EXPECTED), (actual, EXPECTED)
    for filename, findings in EXPECTED.items():
        assert sorted(line for line, _ in actual[filename]) == sorted(line for line, _ in findings)
        for line, prefix in findings:
            message = next(message for actual_line, message in actual[filename] if actual_line == line)
            assert message.startswith(prefix + ";"), (filename, message)
            assert message.endswith("Parent policy or other IDPS controls may apply."), message
            if filename == "mixed.tf":
                assert "base_policy_id=${var.parent_policy}" in message, message
    expected_file = (
        ROOT / "queries/terraform/azure/firewall_policy_idps_exception_review/test"
        / "positive_expected_result.json"
    )
    assert json.loads(expected_file.read_text()) == [{
        "queryName": query["query_name"],
        "severity": query["severity"],
        "line": actual["positive.tf"][0][0],
        "fileName": "positive.tf",
    }]
    print(f"Azure exceptions: {report['files_parsed']} files, {report['total_counter']} review findings")
    combined = scan("/queries")
    assert combined["queries_total"] >= 2, combined
    assert combined["queries_failed_to_execute"] == 0, combined
    assert combined["files_failed_to_scan"] == 0, combined
    assert combined["files_parsed"] == 15, combined
    counts = {item["query_id"]: len(item["files"]) for item in combined["queries"]}
    assert counts[QUERY_ID] == 13, counts
    assert counts["2b81fcb8-c59a-4ebd-a350-82e5fb5c5aa4"] == 2, counts
    print("Combined Terraform discovery: both Azure review queries loaded")


if __name__ == "__main__":
    main()
