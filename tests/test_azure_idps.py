#!/usr/bin/env python3
"""Exercise the Azure Firewall Policy review query in the pinned KICS image."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "2b81fcb8-c59a-4ebd-a350-82e5fb5c5aa4"
EXPECTED = {
    "positive.tf": (1, "Intrusion detection mode is explicitly Alert"),
    "off.tf": (1, "Intrusion detection mode is explicitly Off"),
    "inherited.tf": (1, "Intrusion detection mode is explicitly Off"),
    "missing.tf": (1, "Intrusion detection mode is not declared; effective mode is unknown"),
    "missing_mode.tf": (1, "Intrusion detection mode is not declared; effective mode is unknown"),
    "null.tf": (1, "Intrusion detection mode is not declared; effective mode is unknown"),
    "unknown.tf": (5, "Intrusion detection mode is unresolved"),
    "dynamic.tf": (5, "Intrusion detection configuration is unresolved"),
    "multiple.tf": (15, "Intrusion detection mode is explicitly Alert"),
}


def main():
    with tempfile.TemporaryDirectory(prefix="kics-azure-idps-") as output:
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/queries/terraform/azure/firewall_policy_idps_review/test",
            "-q", "/queries/terraform/azure/firewall_policy_idps_review",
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
    assert report["files_parsed"] == 11, report["files_parsed"]
    assert report["total_counter"] == len(EXPECTED), report["total_counter"]
    assert len(report["queries"]) == 1, report["queries"]
    query = report["queries"][0]
    assert query["query_id"] == QUERY_ID, query
    assert query["severity"] == "INFO", query
    actual = {}
    for finding in query["files"]:
        filename = Path(finding["file_name"]).name
        assert filename not in actual, filename
        actual[filename] = (finding["line"], finding["actual_value"])
    assert set(actual) == set(EXPECTED), (actual, EXPECTED)
    for filename, (line, message) in EXPECTED.items():
        actual_line, actual_message = actual[filename]
        assert actual_line == line, (filename, actual_line)
        assert actual_message.startswith(message), (filename, actual_message)
        assert "Parent policy or other IDPS controls may apply" in actual_message
    assert "base_policy_id=/subscriptions/example/" in actual["inherited.tf"][1]
    assert "base_policy_id=${var.parent_policy_id}" in actual["multiple.tf"][1]
    expected_file = (
        ROOT / "queries/terraform/azure/firewall_policy_idps_review/test"
        / "positive_expected_result.json"
    )
    assert json.loads(expected_file.read_text()) == [{
        "queryName": query["query_name"],
        "severity": query["severity"],
        "line": actual["positive.tf"][0],
        "fileName": "positive.tf",
    }]
    print(f"Azure Terraform: {report['files_parsed']} files, {len(EXPECTED)} review findings")


if __name__ == "__main__":
    main()
