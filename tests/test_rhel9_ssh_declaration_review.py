#!/usr/bin/env python3
"""Verify RHEL 9 guarded SSH configuration declaration fixtures with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "77f95706-8c06-4b7e-bf2e-4319e197cb82"
QUERY_NAME = "RHEL 9 Guarded SSH Configuration Declaration Review"
SUFFIX = (
    "This is text in a guarded task, not effective sshd configuration; Include "
    "ordering, other files, task execution, daemon restart, applicability and "
    "compliance are not established."
)
SSH_CASES = [
    ("Banner", "V-257981", "RHEL-09-255025", "/etc/issue"),
    ("LogLevel", "V-257982", "RHEL-09-255030", "VERBOSE"),
    ("PubkeyAuthentication", "V-257983", "RHEL-09-255035", "yes"),
    ("PermitEmptyPasswords", "V-257984", "RHEL-09-255040", "no"),
    ("PermitRootLogin", "V-257985", "RHEL-09-255045", "no"),
    ("UsePAM", "V-257986", "RHEL-09-255050", "yes"),
    ("HostbasedAuthentication", "V-257992", "RHEL-09-255080", "no"),
    ("PermitUserEnvironment", "V-257993", "RHEL-09-255085", "no"),
    ("RekeyLimit", "V-257994", "RHEL-09-255090", "1G 1h"),
    ("ClientAliveCountMax", "V-257995", "RHEL-09-255095", "1"),
    ("ClientAliveInterval", "V-257996", "RHEL-09-255100", "600"),
    ("GSSAPIAuthentication", "V-258003", "RHEL-09-255135", "no"),
    ("KerberosAuthentication", "V-258004", "RHEL-09-255140", "no"),
    ("IgnoreRhosts", "V-258005", "RHEL-09-255145", "yes"),
    ("IgnoreUserKnownHosts", "V-258006", "RHEL-09-255150", "yes"),
    ("X11forwarding", "V-258007", "RHEL-09-255155", "no"),
    ("StrictModes", "V-258008", "RHEL-09-255160", "yes"),
    ("PrintLastLog", "V-258009", "RHEL-09-255165", "yes"),
    ("X11UseLocalhost", "V-258011", "RHEL-09-255175", "yes"),
]
MODULE_LINES = [6, 14, 22, 30, 38, 46, 54, 62, 70, 78, 86, 94, 102, 110, 118, 126, 134, 142, 150]
EXPECTED = []
for index, (parameter, control, version, value) in enumerate(SSH_CASES):
    kind = index % 4
    path = (
        "/etc/ssh/sshd_config"
        if index % 2 == 0
        else f"/etc/ssh/sshd_config.d/50-rhel9-review-{index}.conf"
    )
    if kind == 0:
        declaration = f"line/value declared literal {parameter} {value}"
    elif kind == 1:
        declaration = f"line/value declared literal {parameter}={value}"
    elif kind == 2:
        declaration = f"content declares literal text {parameter} {value}"
    else:
        declaration = f"block declares literal text {parameter} {value}"
    EXPECTED.append(
        (
            "positive.yaml",
            MODULE_LINES[index],
            f"{control} {version} SSH declaration review",
            f"path={path}; source-declared expected directive={parameter} {value}; "
            f"declared={declaration}",
        )
    )
EXPECTED.extend(
    [
        (
            "unknown.yaml",
            6,
            "V-257985 RHEL-09-255045 SSH declaration review",
            "path=/etc/ssh/sshd_config; source-declared expected directive=PermitRootLogin no; "
            "declared=line/value declared literal PermitRootLogin yes",
        ),
        (
            "unknown.yaml",
            14,
            "V-257984 RHEL-09-255040 SSH declaration review",
            "path=/etc/ssh/sshd_config.d/30-auth.conf; "
            "source-declared expected directive=PermitEmptyPasswords no; "
            "declared=regexp identifies the directive; line/value is not declared",
        ),
        (
            "unknown.yaml",
            20,
            "V-257985 RHEL-09-255045 SSH declaration review",
            "path=/etc/ssh/sshd_config; source-declared expected directive=PermitRootLogin no; "
            "declared=line/value unknown because the directive value is templated",
        ),
        (
            "unknown.yaml",
            28,
            "V-257983 RHEL-09-255035 SSH declaration review",
            "path=/etc/ssh/sshd_config; source-declared expected directive=PubkeyAuthentication yes; "
            "declared=content is unknown because the payload includes a template",
        ),
    ]
)


def scan():
    query = ROOT / "queries" / "ansible" / "redhat" / (
        "rhel9_ssh_declaration_review"
    )
    with tempfile.TemporaryDirectory(prefix="kics-rhel9-ssh-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/queries/ansible/redhat/rhel9_ssh_declaration_review/test",
            "-q", "/queries/ansible/redhat/rhel9_ssh_declaration_review",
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
