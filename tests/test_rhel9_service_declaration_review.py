#!/usr/bin/env python3
"""Verify RHEL 9 guarded service declaration fixtures with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "dc793bb3-8578-4c01-9d9a-94d921238cc0"
QUERY_NAME = "RHEL 9 Guarded Service and Bluetooth Declaration Review"
SUFFIX = (
    "The task has a literal RHEL 9 when guard; it does not establish host "
    "identity, task execution, effective service state, applicability, "
    "exceptions or compliance. Terraform is not evaluated."
)
FILE_SUFFIX = (
    "The task has a literal RHEL 9 when guard; it does not establish host "
    "identity, task execution, effective modprobe policy, reboot, an approved "
    "exception or compliance. Templates and Terraform guest commands are not evaluated."
)
EXPECTED = [
    ("positive.yaml", 6, "V-257783 RHEL-09-211040 service declaration review",
     "service=systemd-journald; state=declared started; enabled=declared true; masked=not declared; task loop=not declared"),
    ("positive.yaml", 103, "V-257785 RHEL-09-211050 service declaration review",
     "service=ctrl-alt-del.target; state=declared stopped; enabled=declared false; masked=declared true; task loop=not declared"),
    ("positive.yaml", 15, "V-257786 RHEL-09-211055 service declaration review",
     "service=debug-shell.service; state=declared stopped; enabled=declared false; masked=declared true; task loop=not declared"),
    ("positive.yaml", 23, "V-257818 RHEL-09-213115 service declaration review",
     "service=kdump; state=declared stopped; enabled=declared false; masked=declared true; task loop=not declared"),
    ("positive.yaml", 33, "V-257936 RHEL-09-251015 service declaration review",
     "service=firewalld; state=declared started; enabled=declared true; masked=not declared; task loop=not declared"),
    ("positive.yaml", 42, "V-257944 RHEL-09-252015 service declaration review",
     "service=chronyd; state=declared started; enabled=declared true; masked=not declared; task loop=not declared"),
    ("positive.yaml", 51, "V-258036 RHEL-09-291020 service declaration review",
     "service=usbguard; state=declared started; enabled=declared true; masked=not declared; task loop=not declared"),
    ("positive.yaml", 60, "V-258039 RHEL-09-291035 Bluetooth module configuration review",
     "path=/etc/modprobe.d/bluetooth.conf; declared configuration=literal content includes both required directives"),
    ("positive.yaml", 71, "V-258039 RHEL-09-291035 Bluetooth module configuration review",
     "path=/etc/modprobe.d/bluetooth.conf; declared configuration=literal blacklist directive declared"),
    ("positive.yaml", 79, "V-258039 RHEL-09-291035 Bluetooth module configuration review",
     "path=/etc/modprobe.conf; declared configuration=literal install directive declared"),
    ("unknown.yaml", 6, "V-257936 RHEL-09-251015 service declaration review",
     "service=firewalld; state=not declared; enabled=not declared; masked=not declared; task loop=not declared"),
    ("unknown.yaml", 13, "V-257944 RHEL-09-252015 service declaration review",
     "service=chronyd; state=unknown; enabled=unknown; masked=not declared; task loop=not declared"),
    ("unknown.yaml", 22, "V-258036 RHEL-09-291020 service declaration review",
     "service=usbguard; state=unknown; enabled=unknown; masked=not declared; task loop=not declared"),
    ("unknown.yaml", 29, "V-257818 RHEL-09-213115 service declaration review",
     "service=kdump; state=not declared; enabled=declared false; masked=not declared; task loop=declared; not expanded"),
    ("positive.yaml", 113, "V-257782 RHEL-09-211035 service declaration review",
     "service=rngd; state=declared started; enabled=declared true; masked=not declared; task loop=not declared"),
    ("unknown.yaml", 114, "V-257782 RHEL-09-211035 service declaration review",
     "service=rngd; state=not declared; enabled=not declared; masked=not declared; task loop=not declared"),
    ("unknown.yaml", 66, "V-258039 RHEL-09-291035 Bluetooth module configuration review",
     "path=/etc/modprobe.d/bluetooth.conf; declared configuration=source file content unknown"),
    ("unknown.yaml", 74, "V-258039 RHEL-09-291035 Bluetooth module configuration review",
     "path=/etc/modprobe.d/bluetooth.conf; declared configuration=unknown"),
    ("unknown.yaml", 82, "V-258039 RHEL-09-291035 Bluetooth module configuration review",
     "path=/etc/modprobe.d/bluetooth.conf; declared configuration=unknown"),
    ("positive.yaml", 122, "V-258152 RHEL-09-653015 service declaration review",
     "service=auditd.service; state=declared started; enabled=declared true; masked=not declared; task loop=not declared"),
    ("unknown.yaml", 121, "V-258152 RHEL-09-653015 service declaration review",
     "service=auditd; state=not declared; enabled=not declared; masked=not declared; task loop=not declared"),
    ("unknown.yaml", 128, "V-258152 RHEL-09-653015 service declaration review",
     "service=auditd.service; state=unknown; enabled=unknown; masked=not declared; task loop=not declared"),
    ("positive.yaml", 131, "V-257849 RHEL-09-231040 service declaration review",
     "service=autofs.service; state=declared stopped; enabled=declared false; masked=declared true; task loop=not declared"),
    ("unknown.yaml", 137, "V-257849 RHEL-09-231040 service declaration review",
     "service=autofs; state=not declared; enabled=not declared; masked=not declared; task loop=not declared"),
    ("unknown.yaml", 144, "V-257849 RHEL-09-231040 service declaration review",
     "service=autofs.service; state=unknown; enabled=unknown; masked=not declared; task loop=not declared"),
]


def scan():
    query = ROOT / "queries" / "ansible" / "redhat" / (
        "rhel9_service_declaration_review"
    )
    with tempfile.TemporaryDirectory(prefix="kics-rhel9-services-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/queries/ansible/redhat/rhel9_service_declaration_review/test",
            "-q", "/queries/ansible/redhat/rhel9_service_declaration_review",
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
        (
            name,
            line,
            key,
            f"{value}. {FILE_SUFFIX if 'V-258039' in key else SUFFIX}",
        )
        for name, line, key, value in EXPECTED
    ]
    assert sorted(actual) == sorted(expected), actual
    for finding in result["files"]:
        if finding["search_key"].startswith(("V-258152 ", "V-257849 ")):
            assert finding["search_line"] == finding["line"]
            assert finding["expected_value"] == (
                "Review the RHEL 9 service declaration for "
                + finding["search_key"].split()[0]
            )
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
