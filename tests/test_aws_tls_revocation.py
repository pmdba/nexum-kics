#!/usr/bin/env python3
"""Exercise AWS server-certificate revocation review with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "8fe260ad-12dc-4e72-b9b7-ebbc41c9f169"


def finding(line, name, ca, revoked, unknown, configuration):
    return (
        line,
        f"aws_networkfirewall_tls_inspection_configuration[{name}]",
        f"Certificate authority={ca}; revoked status action={revoked}; "
        f"unknown status action={unknown}; configuration={configuration}. "
        "Applicability and other validation controls require review.",
    )


DECLARED = "statically declared"
EXPECTED = {
    "positive.tf": [finding(1, "revoked_pass", "declared", "PASS", "DROP", DECLARED)],
    "unknown_pass.tf": [finding(1, "unknown_pass", "declared", "REJECT", "PASS", DECLARED)],
    "missing_check.tf": [finding(1, "missing_check", "declared", "not declared", "not declared", DECLARED)],
    "missing_action.tf": [finding(1, "missing_action", "declared", "not declared", "DROP", DECLARED)],
    "null_action.tf": [finding(1, "null_action", "declared", "unknown", "DROP", DECLARED)],
    "unknown_action.tf": [finding(5, "unknown_action", "declared", "unknown", "DROP", DECLARED)],
    "unsupported_action.tf": [finding(1, "unsupported_action", "declared", "unknown", "DROP", DECLARED)],
    "unknown_ca.tf": [finding(5, "unknown_ca", "unknown", "DROP", "REJECT", DECLARED)],
    "missing_ca.tf": [finding(1, "missing_ca", "not declared", "DROP", "REJECT", DECLARED)],
    "no_identity.tf": [finding(1, "no_identity", "not declared", "not declared", "not declared", DECLARED)],
    "missing_configuration.tf": [finding(1, "missing_configuration", "unknown", "unknown", "unknown", "unknown")],
    "unsupported_plural.tf": [finding(1, "unsupported_plural", "unknown", "unknown", "unknown", "unknown")],
    "dynamic_parent.tf": [finding(5, "dynamic_parent", "unknown", "unknown", "unknown", "unknown")],
    "dynamic_check.tf": [finding(5, "dynamic_check", "declared", "unknown", "unknown", "unknown")],
    "dynamic_mixed.tf": [finding(5, "dynamic_mixed", "declared", "DROP", "REJECT", "unknown")],
    "multiple.tf": [
        finding(1, "first", "declared", "PASS", "DROP", DECLARED),
        finding(18, "second", "declared", "DROP", "PASS", DECLARED),
    ],
}


def scan(query_path):
    with tempfile.TemporaryDirectory(prefix="kics-aws-revocation-") as output:
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/queries/terraform/aws/network_firewall_tls_revocation_review/test",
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
    report = scan("/queries/terraform/aws/network_firewall_tls_revocation_review")
    assert report["kics_version"] == "v2.2.3", report["kics_version"]
    assert report["queries_total"] == 1, report
    assert report["queries_failed_to_execute"] == 0, report
    assert report["files_failed_to_scan"] == 0, report
    assert report["files_parsed"] == 20, report["files_parsed"]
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
    expected_file = (
        ROOT / "queries/terraform/aws/network_firewall_tls_revocation_review/test"
        / "positive_expected_result.json"
    )
    assert json.loads(expected_file.read_text()) == [{
        "queryName": query["query_name"],
        "severity": query["severity"],
        "line": actual["positive.tf"][0][0],
        "fileName": "positive.tf",
    }]
    combined = scan("/queries")
    assert combined["queries_failed_to_execute"] == 0, combined
    assert combined["files_failed_to_scan"] == 0, combined
    assert combined["files_parsed"] == 20, combined
    counts = {item["query_id"]: len(item["files"]) for item in combined["queries"]}
    assert counts[QUERY_ID] == sum(map(len, EXPECTED.values())), counts
    print(f"AWS revocation: {report['files_parsed']} files, {report['total_counter']} review findings")
    print("Combined Terraform discovery: revocation query loaded")


if __name__ == "__main__":
    main()
