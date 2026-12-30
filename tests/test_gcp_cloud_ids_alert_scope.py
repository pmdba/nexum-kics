#!/usr/bin/env python3
"""Exercise Google Cloud IDS alert scope review using pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "22f0cd27-9a11-430b-b599-efc5d8020825"
QUERY_DIR = "terraform/gcp/cloud_ids_alert_scope_review"


def finding(line, name, severity, exceptions):
    return (
        line,
        f"google_cloud_ids_endpoint[{name}]",
        f"Minimum alert severity={severity}; threat exceptions={exceptions}. "
        "Effective monitoring and prevention require review.",
    )


EXPECTED = {
    "positive.tf": [finding(1, "higher_threshold", "HIGH", "none declared")],
    "exceptions.tf": [finding(1, "excluded_threat", "INFORMATIONAL", "declared")],
    "missing.tf": [finding(1, "missing", "not declared", "not declared")],
    "null.tf": [finding(1, "nulls", "not declared", "not declared")],
    "missing_exceptions.tf": [finding(1, "missing_exceptions", "INFORMATIONAL", "not declared")],
    "null_exceptions.tf": [finding(1, "null_exceptions", "INFORMATIONAL", "not declared")],
    "unknown_severity.tf": [finding(5, "unknown_severity", "unknown", "none declared")],
    "unknown_list.tf": [finding(5, "unknown_list", "INFORMATIONAL", "unknown")],
    "unknown_item.tf": [finding(5, "unknown_item", "INFORMATIONAL", "declared and unknown")],
    "invalid.tf": [finding(1, "invalid", "unknown", "unknown")],
    "empty_item.tf": [finding(1, "empty_item", "INFORMATIONAL", "unknown")],
    "all_thresholds.tf": [
        finding(1, "low", "LOW", "none declared"),
        finding(6, "medium", "MEDIUM", "none declared"),
        finding(11, "critical", "CRITICAL", "none declared"),
    ],
}


def scan(query_path):
    with tempfile.TemporaryDirectory(prefix="kics-gcp-ids-") as output:
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", f"/queries/{QUERY_DIR}/test",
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
    report = scan(f"/queries/{QUERY_DIR}")
    assert report["kics_version"] == "v2.2.3", report["kics_version"]
    assert report["queries_total"] == 1, report
    assert report["queries_failed_to_execute"] == 0, report
    assert report["files_failed_to_scan"] == 0, report
    assert report["files_parsed"] == 14, report["files_parsed"]
    assert report["total_counter"] == sum(map(len, EXPECTED.values())), report
    assert len(report["queries"]) == 1, report["queries"]
    query = report["queries"][0]
    assert query["query_id"] == QUERY_ID, query
    assert query["severity"] == "INFO", query
    actual = {}
    for item in query["files"]:
        actual.setdefault(Path(item["file_name"]).name, []).append(
            (item["line"], item["search_key"], item["actual_value"])
        )
    assert set(actual) == set(EXPECTED), (actual, EXPECTED)
    for filename, findings in EXPECTED.items():
        assert sorted(actual[filename]) == sorted(findings), (filename, actual[filename])
    expected_file = ROOT / "queries" / QUERY_DIR / "test/positive_expected_result.json"
    assert json.loads(expected_file.read_text()) == [{
        "queryName": query["query_name"],
        "severity": query["severity"],
        "line": actual["positive.tf"][0][0],
        "fileName": "positive.tf",
    }]
    combined = scan("/queries")
    assert combined["queries_failed_to_execute"] == 0, combined
    assert combined["files_failed_to_scan"] == 0, combined
    assert combined["files_parsed"] == 14, combined
    counts = {item["query_id"]: len(item["files"]) for item in combined["queries"]}
    assert counts[QUERY_ID] == sum(map(len, EXPECTED.values())), counts
    print(f"Google Cloud IDS: {report['files_parsed']} files, {report['total_counter']} review findings")
    print("Combined Terraform discovery: Google Cloud IDS query loaded")


if __name__ == "__main__":
    main()
