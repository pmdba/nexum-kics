#!/usr/bin/env python3
"""Verify RHEL 9 guarded systemd default-target reviews with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "145c6768-62a7-4fd8-9d60-08661cca7dda"
QUERY_NAME = "RHEL 9 Guarded systemd Default Target Symlink Review"
SUFFIX = (
    "The source permits an ISSO-approved graphical default; this review does "
    "not determine approval, effective systemd configuration, actual boot "
    "target, task execution, host identity or compliance."
)
EXPECTED = [
    (
        "positive.yaml",
        6,
        "V-257781 RHEL-09-211030 default boot target declaration review",
        "path=/etc/systemd/system/default.target; state=declared link; "
        "link target=declared literal /usr/lib/systemd/system/multi-user.target; "
        "force=not declared; documented default=false; not inferred; "
        "task loop=not declared",
    ),
    (
        "positive.yaml",
        15,
        "V-257781 RHEL-09-211030 default boot target declaration review",
        "path=/etc/systemd/system/default.target; state=declared link; "
        "link target=declared literal /usr/lib/systemd/system/graphical.target; "
        "force=declared false; task loop=not declared",
    ),
    (
        "positive.yaml",
        23,
        "V-257781 RHEL-09-211030 default boot target declaration review",
        "path=/etc/systemd/system/default.target; state=declared link; "
        "link target=unknown; force=not declared; documented default=false; "
        "not inferred; task loop=not declared",
    ),
    (
        "positive.yaml",
        32,
        "V-257781 RHEL-09-211030 default boot target declaration review",
        "path=/etc/systemd/system/default.target; state=not declared; "
        "documented default=current state if path exists, file otherwise; "
        "not inferred; link target=not declared; "
        "force=not declared; documented default=false; not inferred; "
        "task loop=not declared",
    ),
    (
        "unknown.yaml",
        6,
        "V-257781 RHEL-09-211030 default boot target declaration review",
        "path=/etc/systemd/system/default.target; state=declared link; "
        "link target=unknown; force=not declared; documented default=false; "
        "not inferred; task loop=not declared",
    ),
    (
        "unknown.yaml",
        15,
        "V-257781 RHEL-09-211030 default boot target declaration review",
        "path=/etc/systemd/system/default.target; state=unknown; "
        "link target=unknown; force=not declared; documented default=false; "
        "not inferred; task loop=not declared",
    ),
    (
        "unknown.yaml",
        24,
        "V-257781 RHEL-09-211030 default boot target declaration review",
        "path=/etc/systemd/system/default.target; state=declared link; "
        "link target=declared literal /usr/lib/systemd/system/multi-user.target; "
        "force=not declared; documented default=false; not inferred; "
        "task loop=declared; not expanded",
    ),
]


def scan():
    query = ROOT / "queries" / "ansible" / "redhat" / (
        "rhel9_default_target_symlink_review"
    )
    with tempfile.TemporaryDirectory(prefix="kics-rhel9-target-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p",
            "/queries/ansible/redhat/"
            "rhel9_default_target_symlink_review/test",
            "-q",
            "/queries/ansible/redhat/rhel9_default_target_symlink_review",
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
