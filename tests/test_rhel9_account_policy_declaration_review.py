#!/usr/bin/env python3
"""Verify RHEL 9 guarded account-policy declarations with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "012a421f-0b92-4386-9729-0c58058b0d37"
QUERY_NAME = "RHEL 9 Guarded Account Policy Declaration Review"
SUFFIX = (
    "This is guarded configuration text only; authselect/PAM activation, "
    "merged-file precedence, task execution, centralized-account applicability "
    "and compliance are not established."
)
ACCOUNT_CASES = [
    ("PASS_MAX_DAYS", "V-258041", "RHEL-09-411010", "180", "/etc/login.defs"),
    ("deny", "V-258054", "RHEL-09-411075", "3", "/etc/security/faillock.conf"),
    ("even_deny_root", "V-258055", "RHEL-09-411080", "", "/etc/security/faillock.conf"),
    ("fail_interval", "V-258056", "RHEL-09-411085", "900", "/etc/security/faillock.conf"),
    ("unlock_time", "V-258057", "RHEL-09-411090", "0", "/etc/security/faillock.conf"),
    ("dir", "V-258060", "RHEL-09-411105", "/var/log/faillock", "/etc/security/faillock.conf"),
    ("audit", "V-258070", "RHEL-09-412045", "", "/etc/security/faillock.conf"),
    ("lcredit", "V-258102", "RHEL-09-611065", "-1", "/etc/security/pwquality.conf"),
    ("dcredit", "V-258103", "RHEL-09-611070", "-1", "/etc/security/pwquality.conf.d/50-rhel9.conf"),
    ("PASS_MIN_DAYS", "V-258104", "RHEL-09-611075", "1", "/etc/login.defs"),
    ("minlen", "V-258107", "RHEL-09-611090", "15", "/etc/security/pwquality.conf.d/50-rhel9.conf"),
    ("ocredit", "V-258109", "RHEL-09-611100", "-1", "/etc/security/pwquality.conf"),
    ("ucredit", "V-258111", "RHEL-09-611110", "-1", "/etc/security/pwquality.conf.d/50-rhel9.conf"),
    ("difok", "V-258112", "RHEL-09-611115", "8", "/etc/security/pwquality.conf"),
]
MODULE_LINES = [6, 14, 22, 30, 38, 46, 54, 62, 70, 78, 86, 94, 102, 110]
EXPECTED = []
for index, (parameter, control, version, value, path) in enumerate(ACCOUNT_CASES):
    kind = index % 4
    expected_setting = f"{parameter} {value}".rstrip() if value else parameter
    if kind == 0:
        declaration = f"line/value declared literal {expected_setting}"
    elif kind == 1:
        declaration = f"line/value declared literal {parameter}={value}".rstrip("=")
    elif kind == 2:
        declaration = f"content declares literal text {expected_setting}"
    else:
        declaration = f"block declares literal text {expected_setting}"
    EXPECTED.append(
        (
            "positive.yaml",
            MODULE_LINES[index],
            f"{control} {version} account policy declaration review",
            f"path={path}; source-declared expected setting="
            f"{parameter}{f' {value}' if value else ''}; declared={declaration}",
        )
    )
EXPECTED.extend(
    [
        (
            "unknown.yaml",
            6,
            "V-258041 RHEL-09-411010 account policy declaration review",
            "path=/etc/login.defs; source-declared expected setting=PASS_MAX_DAYS 180; "
            "declared=line/value declared literal PASS_MAX_DAYS 365",
        ),
        (
            "unknown.yaml",
            14,
            "V-258054 RHEL-09-411075 account policy declaration review",
            "path=/etc/security/faillock.conf; source-declared expected setting=deny 3; "
            "declared=regexp identifies the setting; line/value is not declared",
        ),
        (
            "unknown.yaml",
            20,
            "V-258107 RHEL-09-611090 account policy declaration review",
            "path=/etc/security/pwquality.conf; source-declared expected setting=minlen 15; "
            "declared=line/value unknown because the setting value is templated",
        ),
        (
            "unknown.yaml",
            28,
            "V-258102 RHEL-09-611065 account policy declaration review",
            "path=/etc/security/pwquality.conf.d/99-custom.conf; "
            "source-declared expected setting=lcredit -1; "
            "declared=content is unknown because the payload includes a template",
        ),
    ]
)


def scan():
    query = ROOT / "queries" / "ansible" / "redhat" / (
        "rhel9_account_policy_declaration_review"
    )
    with tempfile.TemporaryDirectory(prefix="kics-rhel9-account-policy-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/queries/ansible/redhat/rhel9_account_policy_declaration_review/test",
            "-q", "/queries/ansible/redhat/rhel9_account_policy_declaration_review",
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
