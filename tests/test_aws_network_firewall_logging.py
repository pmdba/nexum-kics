#!/usr/bin/env python3
"""Exercise the AWS Network Firewall log-type review query."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "084f38a8-9257-40b6-9618-1565a44f60b4"
UNKNOWN = "ALERT=unknown; FLOW=unknown; unresolved configuration=yes"
FLOW_ONLY = "ALERT=not declared; FLOW=declared; unresolved configuration=no"
ALERT_ONLY = "ALERT=declared; FLOW=not declared; unresolved configuration=no"
EXPECTED = {
    "positive.tf": [(1, FLOW_ONLY)],
    "alert_only.tf": [(1, ALERT_ONLY)],
    "tls_only.tf": [(1, "ALERT=not declared; FLOW=not declared; unresolved configuration=no")],
    "missing.tf": [(1, UNKNOWN)],
    "missing_destinations.tf": [(1, UNKNOWN)],
    "missing_type.tf": [(1, UNKNOWN)],
    "null.tf": [(1, UNKNOWN)],
    "unknown.tf": [(5, UNKNOWN)],
    "dynamic.tf": [(5, UNKNOWN)],
    "dynamic_outer.tf": [(5, UNKNOWN)],
    "partial_unknown.tf": [(5, "ALERT=unknown; FLOW=declared; unresolved configuration=yes")],
    "complete_plus_unknown.tf": [(5, "ALERT=declared; FLOW=declared; unresolved configuration=yes")],
    "multiple.tf": [(1, FLOW_ONLY), (12, ALERT_ONLY)],
}


def main():
    with tempfile.TemporaryDirectory(prefix="kics-aws-logging-") as output:
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/queries/terraform/aws/network_firewall_logging_review/test",
            "-q", "/queries/terraform/aws/network_firewall_logging_review",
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
        report = json.loads((Path(output) / "results.json").read_text())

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
        message = finding["actual_value"]
        suffix = ". Other monitoring may exist."
        assert message.endswith(suffix), (filename, message)
        actual.setdefault(filename, []).append((finding["line"], message.removesuffix(suffix)))
    assert set(actual) == set(EXPECTED), (actual, EXPECTED)
    for filename, findings in EXPECTED.items():
        assert sorted(actual[filename]) == sorted(findings), (filename, actual[filename])
    expected_file = (
        ROOT / "queries/terraform/aws/network_firewall_logging_review/test"
        / "positive_expected_result.json"
    )
    assert json.loads(expected_file.read_text()) == [{
        "queryName": query["query_name"],
        "severity": query["severity"],
        "line": actual["positive.tf"][0][0],
        "fileName": "positive.tf",
    }]
    print(f"AWS Terraform: {report['files_parsed']} files, {report['total_counter']} review findings")


if __name__ == "__main__":
    main()
