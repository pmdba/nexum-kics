#!/usr/bin/env python3
"""Verify NDM V-202019 attempt-threshold fixtures with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
TF_ID = "305c8ec9-20b6-4236-b860-faf0d42b5801"
SUFFIX = (
    "NDM V-202019 declaration review only; the schema exposes no 15-minute "
    "lockout-duration setting, and this result does not establish a time "
    "window, effective lockout behavior, device applicability or deployed "
    "state. Terraform expressions and dynamic blocks are not evaluated."
)
EXPECTED = [
    (
        "positive.tf", 1,
        "iosxe_aaa[three_attempt_threshold].Invalid logon attempt threshold review",
        f"local_authentication_max_fail_attempts=declared 3. {SUFFIX}",
    ),
    (
        "positive.tf", 5,
        "iosxe_aaa[other_threshold].Invalid logon attempt threshold review",
        f"local_authentication_max_fail_attempts=declared 5. {SUFFIX}",
    ),
    (
        "unknown.tf", 1,
        "iosxe_aaa[missing_threshold].Invalid logon attempt threshold review",
        f"local_authentication_max_fail_attempts=not declared. {SUFFIX}",
    ),
    (
        "unknown.tf", 3,
        "iosxe_aaa[null_threshold].Invalid logon attempt threshold review",
        f"local_authentication_max_fail_attempts=unknown. {SUFFIX}",
    ),
    (
        "unknown.tf", 7,
        "iosxe_aaa[expression_threshold].Invalid logon attempt threshold review",
        f"local_authentication_max_fail_attempts=unknown. {SUFFIX}",
    ),
    (
        "unknown.tf", 11,
        "iosxe_aaa[dynamic_unrelated_block].Invalid logon attempt threshold review",
        f"local_authentication_max_fail_attempts=not declared. {SUFFIX}",
    ),
]


def scan():
    query = ROOT / "queries" / "terraform" / "cisco" / (
        "ndm_invalid_logon_attempt_threshold_review"
    )
    with tempfile.TemporaryDirectory(prefix="kics-ndm-lockout-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/queries/terraform/cisco/ndm_invalid_logon_attempt_threshold_review/test",
            "-q", "/queries/terraform/cisco/ndm_invalid_logon_attempt_threshold_review",
            "-t", "Terraform",
            "-o", "/output",
            "--report-formats", "json",
            "--disable-secrets",
            "--ignore-on-exit", "results",
            "--no-progress",
            "--ci",
        ]
        completed = subprocess.run(command, capture_output=True, text=True)
        report_path = output / "results.json"
        if not report_path.is_file():
            raise RuntimeError(
                f"KICS did not write a report (exit {completed.returncode}):\n"
                f"{completed.stdout}\n{completed.stderr}"
            )
        report = json.loads(report_path.read_text())
        if completed.returncode:
            raise RuntimeError(
                f"KICS failed (exit {completed.returncode}):\n"
                f"{completed.stdout}\n{completed.stderr}\nReport: {report}"
            )

    assert report["kics_version"] == "v2.2.3", report["kics_version"]
    assert report["queries_total"] == 1, report
    assert report["queries_failed_to_execute"] == 0, report
    assert report["files_failed_to_scan"] == 0, report
    assert report["files_parsed"] == 2, report
    assert report["total_counter"] == len(EXPECTED), report
    query_result = report["queries"][0]
    assert query_result["query_id"] == TF_ID, query_result
    assert query_result["severity"] == "INFO", query_result
    actual = [
        (
            Path(finding["file_name"]).name,
            finding["line"],
            finding["search_key"],
            finding["actual_value"],
        )
        for finding in query_result["files"]
    ]
    assert sorted(actual) == sorted(EXPECTED), actual
    expected_positive = json.loads(
        (query / "test" / "positive_expected_result.json").read_text()
    )
    positive = [
        {
            "queryName": query_result["query_name"],
            "severity": "INFO",
            "line": line,
            "fileName": filename,
        }
        for filename, line, _, _ in EXPECTED
        if filename.startswith("positive.")
    ]
    assert expected_positive == positive, expected_positive
    print(
        f"terraform: files={report['files_parsed']} findings={report['total_counter']} "
        f"query={query_result['query_id']}"
    )


if __name__ == "__main__":
    scan()
