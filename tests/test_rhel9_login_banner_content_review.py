#!/usr/bin/env python3
"""Verify RHEL 9 guarded CLI login-banner content reviews with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "b06c9758-8d28-415b-836e-b10e897f101d"
QUERY_NAME = "RHEL 9 Guarded CLI Login Banner Content Review"
SUFFIX = (
    "Source-check phrase matches are informational and do not establish exact "
    "banner text, file contents, approval, task execution, host identity or "
    "compliance."
)
EXPECTED = [
    (
        "positive.yaml",
        6,
        "V-257779 RHEL-09-211020 CLI login banner content review",
        "path=/etc/issue; declared content=literal text contains 5 of 5 "
        "source-check phrases; exact text not established; task loop=not declared",
    ),
    (
        "positive.yaml",
        18,
        "V-257779 RHEL-09-211020 CLI login banner content review",
        "path=/etc/issue; declared content=literal text contains 1 of 5 "
        "source-check phrases; exact text not established; task loop=not declared",
    ),
    (
        "positive.yaml",
        24,
        "V-257779 RHEL-09-211020 CLI login banner content review",
        "path=/etc/issue; declared content=literal text contains 2 of 5 "
        "source-check phrases; exact text not established; task loop=not declared",
    ),
    (
        "positive.yaml",
        34,
        "V-257779 RHEL-09-211020 CLI login banner content review",
        "path=/etc/issue; declared content=rendered template content unknown; "
        "task loop=not declared",
    ),
    (
        "positive.yaml",
        42,
        "V-257779 RHEL-09-211020 CLI login banner content review",
        "path=/etc/issue; declared content=assembled source content unknown; "
        "task loop=not declared",
    ),
    (
        "positive.yaml",
        50,
        "V-257779 RHEL-09-211020 CLI login banner content review",
        "path=/etc/issue; declared content=downloaded content unknown; "
        "task loop=not declared",
    ),
    (
        "positive.yaml",
        58,
        "V-257779 RHEL-09-211020 CLI login banner content review",
        "path=/etc/issue; declared content=literal replacement contains 1 of "
        "5 source-check phrases; resulting file content unknown; "
        "task loop=not declared",
    ),
    (
        "positive.yaml",
        67,
        "V-257779 RHEL-09-211020 CLI login banner content review",
        "path=/etc/issue; declared content=literal text contains 1 of 5 "
        "source-check phrases; exact text not established; task loop=not declared",
    ),
    (
        "positive.yaml",
        75,
        "V-257779 RHEL-09-211020 CLI login banner content review",
        "path=/etc/issue; declared content=literal text contains 1 of 5 "
        "source-check phrases; exact text not established; task loop=not declared",
    ),
    (
        "positive.yaml",
        83,
        "V-257779 RHEL-09-211020 CLI login banner content review",
        "path=/etc/issue; declared content=literal text contains 1 of 5 "
        "source-check phrases; exact text not established; task loop=not declared",
    ),
    (
        "unknown.yaml",
        6,
        "V-257779 RHEL-09-211020 CLI login banner content review",
        "path=/etc/issue; declared content=source content unknown; "
        "task loop=not declared",
    ),
    (
        "unknown.yaml",
        14,
        "V-257779 RHEL-09-211020 CLI login banner content review",
        "path=/etc/issue; declared content=unknown; task loop=not declared",
    ),
    (
        "unknown.yaml",
        22,
        "V-257779 RHEL-09-211020 CLI login banner content review",
        "path=/etc/issue; declared content=unknown; task loop=not declared",
    ),
    (
        "unknown.yaml",
        30,
        "V-257779 RHEL-09-211020 CLI login banner content review",
        "path=/etc/issue; declared content=not declared; task loop=not declared",
    ),
    (
        "unknown.yaml",
        37,
        "V-257779 RHEL-09-211020 CLI login banner content review",
        "path=/etc/issue; declared content=literal text contains 1 of 5 "
        "source-check phrases; exact text not established; "
        "task loop=declared; not expanded",
    ),
    (
        "unknown.yaml",
        72,
        "V-257779 RHEL-09-211020 CLI login banner content review",
        "path=/etc/issue; declared content=unknown replacement; resulting "
        "file content unknown; task loop=not declared",
    ),
]


def scan():
    query = ROOT / "queries" / "ansible" / "redhat" / (
        "rhel9_login_banner_content_review"
    )
    with tempfile.TemporaryDirectory(prefix="kics-rhel9-banner-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p",
            "/queries/ansible/redhat/"
            "rhel9_login_banner_content_review/test",
            "-q",
            "/queries/ansible/redhat/rhel9_login_banner_content_review",
            "-t", "Ansible",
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
        if report["queries_failed_to_execute"] or report["files_failed_to_scan"]:
            raise RuntimeError(
                f"KICS parse or query failure:\n{completed.stdout}\n"
                f"{completed.stderr}\nReport: {report}"
            )

    assert report["kics_version"] == "v2.2.3", report["kics_version"]
    assert report["queries_total"] == 1, report
    assert report["files_parsed"] == 2, report
    assert report["total_counter"] == len(EXPECTED), report
    result = report["queries"][0]
    assert result["query_id"] == QUERY_ID, result
    assert result["query_name"] == QUERY_NAME, result
    assert result["severity"] == "INFO", result
    actual = [
        (
            Path(finding["file_name"]).name,
            finding["line"],
            finding["search_key"],
            finding["actual_value"],
        )
        for finding in result["files"]
    ]
    expected = [
        (name, line, key, f"{value}. {SUFFIX}")
        for name, line, key, value in EXPECTED
    ]
    assert sorted(actual) == sorted(expected), actual
    positive = json.loads(
        (query / "test" / "positive_expected_result.json").read_text()
    )
    assert positive == [
        {
            "queryName": QUERY_NAME,
            "severity": "INFO",
            "line": line,
            "fileName": filename,
        }
        for filename, line, _, _ in EXPECTED
        if filename == "positive.yaml"
    ]
    print(
        f"Ansible: files={report['files_parsed']} findings={report['total_counter']} "
        f"query={result['query_id']}"
    )


if __name__ == "__main__":
    scan()
