#!/usr/bin/env python3
"""Exercise ALB client-authentication review using pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "aa6a24f8-4f52-4695-a55d-c494bdd8b68a"
QUERY_DIR = "terraform/aws/alb_client_authentication_review"


def finding(line, name, mode, store, configuration):
    return (
        line,
        f"aws_lb_listener[{name}]",
        f"Mutual authentication mode={mode}; trust store={store}; "
        f"configuration={configuration}. Applicability, backend validation "
        "and approved revocation source require review.",
    )


DECLARED = "statically declared"
EXPECTED = {
    "positive.tf": [finding(1, "off", "off", "not declared", DECLARED)],
    "passthrough.tf": [finding(1, "passthrough", "passthrough", "not declared", DECLARED)],
    "verify.tf": [finding(1, "verify", "verify", "declared", DECLARED)],
    "verify_expression.tf": [finding(5, "verify_expression", "verify", "unknown", "unknown")],
    "missing_store.tf": [finding(1, "missing_store", "verify", "not declared", "unknown")],
    "null_store.tf": [finding(1, "null_store", "verify", "not declared", "unknown")],
    "empty_store.tf": [finding(1, "empty_store", "verify", "unknown", "unknown")],
    "unknown_mode.tf": [finding(5, "unknown_mode", "unknown", "not declared", "unknown")],
    "missing_mode.tf": [finding(1, "missing_mode", "unknown", "declared", "unknown")],
    "unsupported_mode.tf": [finding(1, "unsupported_mode", "unknown", "not declared", "unknown")],
    "dynamic.tf": [finding(5, "dynamic_auth", "unknown", "unknown", "unknown")],
    "dynamic_mixed.tf": [finding(5, "dynamic_mixed", "verify", "declared", "unknown")],
    "repeated.tf": [finding(1, "repeated", "unknown", "unknown", "unknown")],
    "invalid_off.tf": [finding(1, "invalid_off", "off", "declared", "unknown")],
    "unknown_auth.tf": [finding(5, "unknown_auth", "unknown", "unknown", "unknown")],
    "null_auth.tf": [finding(1, "null_auth", "unknown", "unknown", "unknown")],
    "multiple.tf": [
        finding(1, "first", "off", "not declared", DECLARED),
        finding(7, "second", "passthrough", "not declared", DECLARED),
    ],
}


def scan(query_path):
    with tempfile.TemporaryDirectory(prefix="kics-aws-alb-auth-") as output:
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
    assert report["files_parsed"] == 19, report["files_parsed"]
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
    assert combined["files_parsed"] == 19, combined
    counts = {item["query_id"]: len(item["files"]) for item in combined["queries"]}
    assert counts[QUERY_ID] == sum(map(len, EXPECTED.values())), counts
    print(f"AWS ALB authentication: {report['files_parsed']} files, {report['total_counter']} review findings")
    print("Combined Terraform discovery: AWS ALB authentication query loaded")


if __name__ == "__main__":
    main()
