#!/usr/bin/env python3
"""Verify RHEL 9 guarded SSH file metadata declarations with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "81e78b8d-ef0d-4ae7-bea5-4b9089dbc7cf"
QUERY_NAME = "RHEL 9 Guarded SSH File Metadata Review"
FILE_CONTROL_CASES = [
    ("V-257997", "RHEL-09-255105", "group", "root"),
    ("V-257998", "RHEL-09-255110", "owner", "root"),
    ("V-258000", "RHEL-09-255120", "mode", "0600"),
    ("V-258001", "RHEL-09-255125", "mode", "0644"),
]
SUFFIX = (
    "The module declaration does not prove resulting file metadata, file "
    "identity/existence, complete wildcard coverage, task execution or "
    "compliance."
)
DEFAULT_RECURSE = "not declared; documented default=false; not inferred"
EXPECTED = [
    (
        "positive.yaml",
        6,
        "V-257997 RHEL-09-255105 SSH file metadata review",
        "path=/etc/ssh/sshd_config; declared group=declared root; "
        f"documented recurse default=false; declared recurse={DEFAULT_RECURSE}; "
        "task loop=not declared",
    ),
    (
        "positive.yaml",
        6,
        "V-257998 RHEL-09-255110 SSH file metadata review",
        "path=/etc/ssh/sshd_config; declared owner=declared root; "
        f"documented recurse default=false; declared recurse={DEFAULT_RECURSE}; "
        "task loop=not declared",
    ),
    (
        "positive.yaml",
        15,
        "V-257997 RHEL-09-255105 SSH file metadata review",
        "path=/etc/ssh/sshd_config.d; declared group=declared root; "
        "documented recurse default=false; declared recurse=declared true; "
        "task loop=not declared",
    ),
    (
        "positive.yaml",
        15,
        "V-257998 RHEL-09-255110 SSH file metadata review",
        "path=/etc/ssh/sshd_config.d; declared owner=declared root; "
        "documented recurse default=false; declared recurse=declared true; "
        "task loop=not declared",
    ),
]
for line, path in zip([26, 34, 42, 50], [
    "/etc/ssh/ssh_host_dsa_key",
    "/etc/ssh/ssh_host_ecdsa_key",
    "/etc/ssh/ssh_host_ed25519_key",
    "/etc/ssh/ssh_host_rsa_key",
]):
    EXPECTED.append(
        (
            "positive.yaml",
            line,
            "V-258000 RHEL-09-255120 SSH file metadata review",
            f"path={path}; declared mode=declared 0600; "
            f"documented recurse default=false; declared recurse={DEFAULT_RECURSE}; "
            "task loop=not declared",
        )
    )
for line, path in zip([58, 66, 74, 82], [
    "/etc/ssh/ssh_host_dsa_key.pub",
    "/etc/ssh/ssh_host_ecdsa_key.pub",
    "/etc/ssh/ssh_host_ed25519_key.pub",
    "/etc/ssh/ssh_host_rsa_key.pub",
]):
    EXPECTED.append(
        (
            "positive.yaml",
            line,
            "V-258001 RHEL-09-255125 SSH file metadata review",
            f"path={path}; declared mode=declared 0644; "
            f"documented recurse default=false; declared recurse={DEFAULT_RECURSE}; "
            "task loop=not declared",
        )
    )
EXPECTED.extend(
    [
        (
            "positive.yaml",
            90,
            "V-257997 RHEL-09-255105 SSH file metadata review",
            "path=/etc/ssh/sshd_config; declared group=declared root; "
            "recurse not applicable; "
            "task loop=not declared",
        ),
        (
            "positive.yaml",
            90,
            "V-257998 RHEL-09-255110 SSH file metadata review",
            "path=/etc/ssh/sshd_config; declared owner=declared root; "
            "recurse not applicable; "
            "task loop=not declared",
        ),
        (
            "positive.yaml",
            100,
            "V-257997 RHEL-09-255105 SSH file metadata review",
            "path=/etc/ssh/sshd_config; declared group=declared root; "
            "recurse not applicable; "
            "task loop=not declared",
        ),
        (
            "positive.yaml",
            100,
            "V-257998 RHEL-09-255110 SSH file metadata review",
            "path=/etc/ssh/sshd_config; declared owner=declared root; "
            "recurse not applicable; "
            "task loop=not declared",
        ),
        (
            "positive.yaml",
            110,
            "V-258000 RHEL-09-255120 SSH file metadata review",
            "path=/etc/ssh/ssh_host_rsa_key; declared mode=declared 0600; "
            "recurse not applicable; "
            "task loop=not declared",
        ),
        (
            "positive.yaml",
            118,
            "V-258001 RHEL-09-255125 SSH file metadata review",
            "path=/etc/ssh/ssh_host_rsa_key.pub; declared mode=declared 0644; "
            "recurse not applicable; "
            "task loop=not declared",
        ),
        (
            "positive.yaml",
            126,
            "V-257997 RHEL-09-255105 SSH file metadata review",
            "path=/etc/ssh/sshd_config; declared group=declared root; "
            "recurse not applicable; "
            "task loop=not declared",
        ),
        (
            "positive.yaml",
            126,
            "V-257998 RHEL-09-255110 SSH file metadata review",
            "path=/etc/ssh/sshd_config; declared owner=declared root; "
            "recurse not applicable; "
            "task loop=not declared",
        ),
        (
            "positive.yaml",
            136,
            "V-258000 RHEL-09-255120 SSH file metadata review",
            "path=/etc/ssh/ssh_host_rsa_key; declared mode=declared 0600; "
            "recurse not applicable; "
            "task loop=not declared",
        ),
        (
            "unknown.yaml",
            6,
            "V-257997 RHEL-09-255105 SSH file metadata review",
            "path=/etc/ssh/sshd_config.d; declared group=unknown; "
            "documented recurse default=false; declared recurse=declared true; "
            "task loop=not declared",
        ),
        (
            "unknown.yaml",
            6,
            "V-257998 RHEL-09-255110 SSH file metadata review",
            "path=/etc/ssh/sshd_config.d; declared owner=declared root; "
            "documented recurse default=false; declared recurse=declared true; "
            "task loop=not declared",
        ),
        (
            "unknown.yaml",
            17,
            "V-257997 RHEL-09-255105 SSH file metadata review",
            "path=/etc/ssh/sshd_config; declared group=declared root; "
            f"documented recurse default=false; declared recurse={DEFAULT_RECURSE}; "
            "task loop=not declared",
        ),
        (
            "unknown.yaml",
            17,
            "V-257998 RHEL-09-255110 SSH file metadata review",
            "path=/etc/ssh/sshd_config; declared owner=not declared; "
            f"documented recurse default=false; declared recurse={DEFAULT_RECURSE}; "
            "task loop=not declared",
        ),
        (
            "unknown.yaml",
            23,
            "V-258000 RHEL-09-255120 SSH file metadata review",
            "path=/etc/ssh/ssh_host_rsa_key; declared mode=unknown; "
            f"documented recurse default=false; declared recurse={DEFAULT_RECURSE}; "
            "task loop=not declared",
        ),
        (
            "unknown.yaml",
            31,
            "V-258001 RHEL-09-255125 SSH file metadata review",
            "path=/etc/ssh/ssh_host_rsa_key.pub; declared mode=unknown; "
            f"documented recurse default=false; declared recurse={DEFAULT_RECURSE}; "
            "task loop=not declared",
        ),
        (
            "unknown.yaml",
            39,
            "V-258000 RHEL-09-255120 SSH file metadata review",
            "path=/etc/ssh/ssh_host_rsa_key; declared mode=declared 0640; "
            f"documented recurse default=false; declared recurse={DEFAULT_RECURSE}; "
            "task loop=declared; not expanded",
        ),
    ]
)
SSH_DECLARATION_FIXTURE_TARGETS = [
    ("positive.yaml", 6, "/etc/ssh/sshd_config"),
    ("positive.yaml", 14, "/etc/ssh/sshd_config.d/50-rhel9-review-1.conf"),
    ("positive.yaml", 22, "/etc/ssh/sshd_config"),
    ("positive.yaml", 30, "/etc/ssh/sshd_config.d/50-rhel9-review-3.conf"),
    ("positive.yaml", 38, "/etc/ssh/sshd_config"),
    ("positive.yaml", 46, "/etc/ssh/sshd_config.d/50-rhel9-review-5.conf"),
    ("positive.yaml", 54, "/etc/ssh/sshd_config"),
    ("positive.yaml", 62, "/etc/ssh/sshd_config.d/50-rhel9-review-7.conf"),
    ("positive.yaml", 70, "/etc/ssh/sshd_config"),
    ("positive.yaml", 78, "/etc/ssh/sshd_config.d/50-rhel9-review-9.conf"),
    ("positive.yaml", 86, "/etc/ssh/sshd_config"),
    ("positive.yaml", 94, "/etc/ssh/sshd_config.d/50-rhel9-review-11.conf"),
    ("positive.yaml", 102, "/etc/ssh/sshd_config"),
    ("positive.yaml", 110, "/etc/ssh/sshd_config.d/50-rhel9-review-13.conf"),
    ("positive.yaml", 118, "/etc/ssh/sshd_config"),
    ("positive.yaml", 126, "/etc/ssh/sshd_config.d/50-rhel9-review-15.conf"),
    ("positive.yaml", 134, "/etc/ssh/sshd_config"),
    ("positive.yaml", 142, "/etc/ssh/sshd_config.d/50-rhel9-review-17.conf"),
    ("positive.yaml", 150, "/etc/ssh/sshd_config"),
    ("unknown.yaml", 6, "/etc/ssh/sshd_config"),
    ("unknown.yaml", 14, "/etc/ssh/sshd_config.d/30-auth.conf"),
    ("unknown.yaml", 20, "/etc/ssh/sshd_config"),
    ("unknown.yaml", 28, "/etc/ssh/sshd_config"),
    ("unknown.yaml", 57, "/etc/ssh/sshd_config"),
    ("unknown.yaml", 65, "/etc/ssh/sshd_config"),
]
SSH_DECLARATION_FIXTURE_EXPECTED = [
    (
        filename,
        line,
        f"{control_id} {version} SSH file metadata review",
        f"path={path}; declared {field}=not declared; recurse not applicable; "
        "task loop=not declared",
    )
    for filename, line, path in SSH_DECLARATION_FIXTURE_TARGETS
    for control_id, version, field, _ in FILE_CONTROL_CASES
    if field in {"owner", "group"}
]


def scan():
    query = ROOT / "queries" / "ansible" / "redhat" / (
        "rhel9_ssh_file_metadata_review"
    )
    with tempfile.TemporaryDirectory(prefix="kics-rhel9-ssh-files-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/queries/ansible/redhat/rhel9_ssh_file_metadata_review/test",
            "-q", "/queries/ansible/redhat/rhel9_ssh_file_metadata_review",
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
