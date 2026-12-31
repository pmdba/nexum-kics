#!/usr/bin/env python3
"""Verify RHEL 9 guarded package declaration fixtures with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "5f14a886-e937-4b73-af49-ce7d05b6dd5b"
QUERY_NAME = "RHEL 9 Guarded Package Declaration Review"
SUFFIX = (
    "The task has a literal RHEL 9 when guard; it does not establish host "
    "identity, task execution, installed state, applicability, exceptions or compliance."
)
UNKNOWN_EXPECTED = [
    ("unknown.yaml", 6, "V-258083 RHEL-09-432010 package declaration review",
     "package=sudo; required source direction=present; declared state=not declared; dnf default is effectively present unless autoremove=true; not inferred; autoremove=declared true; task loop=not declared"),
    ("unknown.yaml", 14, "V-257831 RHEL-09-215040 package declaration review",
     "package=telnet-server; required source direction=absent; declared state=unknown; autoremove=not declared; task loop=not declared"),
    ("unknown.yaml", 22, "V-257827 RHEL-09-215020 package declaration review",
     "package=sendmail; required source direction=absent; declared state=unknown; autoremove=not declared; task loop=not declared"),
    ("unknown.yaml", 28, "V-257826 RHEL-09-215015 package declaration review",
     "package=vsftpd; required source direction=absent; declared state=declared absent; autoremove=not declared; task loop=declared; not expanded"),
]
PACKAGE_CASES = [
    ("subscription-manager", "V-257825", "RHEL-09-215010", "present", 6),
    ("vsftpd", "V-257826", "RHEL-09-215015", "absent", 37),
    ("sendmail", "V-257827", "RHEL-09-215020", "absent", 37),
    ("nfs-utils", "V-257828", "RHEL-09-215025", "absent", 37),
    ("telnet-server", "V-257831", "RHEL-09-215040", "absent", 37),
    ("gssproxy", "V-257832", "RHEL-09-215045", "absent", 37),
    ("iprutils", "V-257833", "RHEL-09-215050", "absent", 37),
    ("tuned", "V-257834", "RHEL-09-215055", "absent", 37),
    ("openssl-pkcs11", "V-257838", "RHEL-09-215075", "present", 6),
    ("gnutls-utils", "V-257839", "RHEL-09-215080", "present", 6),
    ("nss-tools", "V-257840", "RHEL-09-215085", "present", 6),
    ("rng-tools", "V-257841", "RHEL-09-215090", "present", 6),
    ("s-nail", "V-257842", "RHEL-09-215095", "present", 6),
    ("firewalld", "V-257935", "RHEL-09-251010", "present", 6),
    ("chrony", "V-257943", "RHEL-09-252010", "present", 6),
    ("libreswan", "V-257954", "RHEL-09-252065", "present", 6),
    ("openssh-clients", "V-257980", "RHEL-09-255020", "present", 6),
    ("usbguard", "V-258035", "RHEL-09-291015", "present", 6),
    ("policycoreutils", "V-258081", "RHEL-09-431025", "present", 6),
    ("policycoreutils-python-utils", "V-258082", "RHEL-09-431030", "present", 6),
    ("sudo", "V-258083", "RHEL-09-432010", "present", 6),
    ("pcsc-lite", "V-258124", "RHEL-09-611175", "present", 6),
    ("opensc", "V-258126", "RHEL-09-611185", "present", 6),
    ("aide", "V-258134", "RHEL-09-651010", "present", 6),
    ("rsyslog", "V-258140", "RHEL-09-652010", "present", 6),
    ("rsyslog-gnutls", "V-258141", "RHEL-09-652015", "present", 6),
    ("audit", "V-258151", "RHEL-09-653010", "present", 6),
    ("audispd-plugins", "V-258175", "RHEL-09-653130", "present", 6),
    ("crypto-policies", "V-258234", "RHEL-09-215100", "present", 6),
    ("postfix", "V-272488", "RHEL-09-215101", "present", 6),
]
EXPECTED = [
    (
        "positive.yaml",
        line,
        f"{control} {version} package declaration review",
        f"package={package}; required source direction={direction}; "
        f"declared state=declared {direction}; autoremove=not declared; "
        "task loop=not declared",
    )
    for package, control, version, direction, line in PACKAGE_CASES
] + [
    (
        "positive.yaml",
        52,
        "V-258083 RHEL-09-432010 package declaration review",
        "package=sudo; required source direction=present; declared state=declared present; autoremove=not declared; task loop=not declared",
    ),
    (
        "positive.yaml",
        60,
        "V-257826 RHEL-09-215015 package declaration review",
        "package=vsftpd; required source direction=absent; declared state=declared absent; autoremove=not declared; task loop=not declared",
    ),
] + UNKNOWN_EXPECTED


def scan():
    query = ROOT / "queries" / "ansible" / "redhat" / (
        "rhel9_package_declaration_review"
    )
    with tempfile.TemporaryDirectory(prefix="kics-rhel9-packages-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/queries/ansible/redhat/rhel9_package_declaration_review/test",
            "-q", "/queries/ansible/redhat/rhel9_package_declaration_review",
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

    assert report["kics_version"] == "v2.2.3", report["kics_version"]
    assert report["queries_total"] == 1, report
    assert report["queries_failed_to_execute"] == 0, report
    assert report["files_failed_to_scan"] == 0, report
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
