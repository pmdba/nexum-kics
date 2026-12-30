#!/usr/bin/env python3
"""Exercise Inspector EC2 scan scope review using pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "65ada6a2-a6d1-4c7d-bc80-e215d1bda5af"
QUERY_DIR = "terraform/aws/inspector_ec2_scan_scope_review"


def finding(line, name, ec2, types, accounts):
    return (
        line,
        f"aws_inspector2_enabler[{name}]",
        f"EC2 scan type={ec2}; scan type list={types}; account scope={accounts}. "
        "Applicability and scanner qualification require review.",
    )


DECLARED = "statically declared"
EXPECTED = {
    "positive.tf": [finding(1, "ecr_only", "not declared", DECLARED, DECLARED)],
    "missing_types.tf": [finding(1, "missing_types", "unknown", "not declared", DECLARED)],
    "null_types.tf": [finding(1, "null_types", "unknown", "not declared", DECLARED)],
    "empty_types.tf": [finding(1, "empty_types", "unknown", "empty", DECLARED)],
    "unknown_types.tf": [finding(5, "unknown_types", "unknown", "unknown", DECLARED)],
    "mixed_types.tf": [finding(5, "mixed_types", "declared", "unknown", DECLARED)],
    "unknown_item.tf": [finding(5, "unknown_item", "unknown", "unknown", DECLARED)],
    "invalid_types.tf": [finding(1, "invalid_types", "unknown", "unknown", DECLARED)],
    "missing_account.tf": [finding(1, "missing_account", "declared", DECLARED, "not declared")],
    "null_account.tf": [finding(1, "null_account", "declared", DECLARED, "not declared")],
    "empty_account.tf": [finding(1, "empty_account", "declared", DECLARED, "empty")],
    "unknown_account.tf": [finding(3, "unknown_account", "declared", DECLARED, "unknown")],
    "mixed_account.tf": [finding(5, "mixed_account", "declared", DECLARED, "unknown")],
    "invalid_account.tf": [finding(1, "invalid_account", "declared", DECLARED, "unknown")],
    "multiple.tf": [
        finding(1, "first", "not declared", DECLARED, DECLARED),
        finding(6, "second", "not declared", DECLARED, DECLARED),
    ],
}


def scan(query_path):
    with tempfile.TemporaryDirectory(prefix="kics-aws-inspector-") as output:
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
    assert report["files_parsed"] == 18, report["files_parsed"]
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
    assert combined["files_parsed"] == 18, combined
    counts = {item["query_id"]: len(item["files"]) for item in combined["queries"]}
    assert counts[QUERY_ID] == sum(map(len, EXPECTED.values())), counts
    print(f"AWS Inspector: {report['files_parsed']} files, {report['total_counter']} review findings")
    print("Combined Terraform discovery: AWS Inspector query loaded")


if __name__ == "__main__":
    main()
