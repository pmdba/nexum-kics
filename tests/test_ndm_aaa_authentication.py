#!/usr/bin/env python3
"""Verify NDM V-202132 AAA declaration-review fixtures with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
TF_ID = "f80f3c7c-4e88-46a4-97a3-6c64a187c48c"
ANSIBLE_ID = "fc28272f-e930-44f7-94c1-ddf039415558"
TF_SUFFIX = (
    "NDM V-202132 declaration review only; server-group membership, configured "
    "device-management line use, authentication success, actual server count "
    "and boundary-device applicability require external evidence. Terraform "
    "expressions and dynamic blocks are not evaluated."
)
ANSIBLE_SUFFIX = (
    "NDM V-202132 server-host declaration review only; this does not establish "
    "primary authentication method order, server-group membership, use on "
    "management lines, effective authentication, actual distinct-server "
    "count or boundary-device applicability. Shared-secret values are "
    "withheld; task loops and dynamic includes are not expanded."
)
EXPECTED = {
    "terraform": [
        (
            "positive.tf", 1,
            "iosxe_aaa_authentication[remote_primary].Primary authentication method review",
            f'Login method lists=2 literal entries; primary method fields=["a1_group=declared ADMIN-AUTH; a1_local=not declared; a1_none=not declared", "a1_group=declared MGMT-AUTH; a1_local=declared false; a1_none=not declared"]. {TF_SUFFIX}',
        ),
        (
            "unknown.tf", 1,
            "iosxe_aaa_authentication[missing_logins].Primary authentication method review",
            f"Login method lists=not declared; primary method fields=not declared. {TF_SUFFIX}",
        ),
        (
            "unknown.tf", 3,
            "iosxe_aaa_authentication[expression_group].Primary authentication method review",
            f'Login method lists=1 literal entries; primary method fields=["a1_group=unknown; a1_local=not declared; a1_none=not declared"]. {TF_SUFFIX}',
        ),
        (
            "unknown.tf", 10,
            "iosxe_aaa_authentication[null_logins].Primary authentication method review",
            f"Login method lists=unknown (null, expression or unsupported collection shape); primary method fields=unknown. {TF_SUFFIX}",
        ),
        (
            "unknown.tf", 14,
            "iosxe_aaa_authentication[dynamic_logins].Primary authentication method review",
            f"Login method lists=not declared; primary method fields=not declared. {TF_SUFFIX}",
        ),
    ],
    "ansible": [
        (
            "positive.yaml", 5,
            "name={{Configure primary RADIUS server host}}.{{cisco.nxos.nxos_aaa_server_host}}",
            f"server_type=declared radius; address=declared 192.0.2.10; task loop=not declared. {ANSIBLE_SUFFIX}",
        ),
        (
            "positive.yaml", 11,
            "name={{Configure secondary TACACS server host}}.{{nxos_aaa_server_host}}",
            f"server_type=declared tacacs; address=declared aaa-backup.example.invalid; task loop=not declared. {ANSIBLE_SUFFIX}",
        ),
        (
            "unknown.yaml", 5,
            "name={{Server type without an address}}.{{nxos_aaa_server_host}}",
            f"server_type=declared radius; address=not declared; task loop=not declared. {ANSIBLE_SUFFIX}",
        ),
        (
            "unknown.yaml", 9,
            "name={{Templated server address}}.{{cisco.nxos.nxos_aaa_server_host}}",
            f"server_type=declared tacacs; address=unknown; task loop=not declared. {ANSIBLE_SUFFIX}",
        ),
        (
            "unknown.yaml", 14,
            "name={{Null server address}}.{{nxos_aaa_server_host}}",
            f"server_type=declared radius; address=unknown; task loop=not declared. {ANSIBLE_SUFFIX}",
        ),
        (
            "unknown.yaml", 19,
            "name={{AAA host task loop is not expanded}}.{{nxos_aaa_server_host}}",
            f"server_type=unknown; address=unknown; task loop=declared; not expanded. {ANSIBLE_SUFFIX}",
        ),
    ],
}


def scan(platform):
    query_dir = (
        "ndm_aaa_primary_authentication_review"
        if platform == "terraform"
        else "ndm_aaa_server_host_review"
    )
    query = ROOT / "queries" / platform / "cisco" / query_dir
    with tempfile.TemporaryDirectory(prefix="kics-ndm-aaa-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", f"/queries/{platform}/cisco/{query_dir}/test",
            "-q", f"/queries/{platform}/cisco/{query_dir}",
            "-t", "Terraform" if platform == "terraform" else "Ansible",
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
                f"{platform} KICS did not write a report "
                f"(exit {completed.returncode}):\n{completed.stdout}\n{completed.stderr}"
            )
        report = json.loads(report_path.read_text())
        if completed.returncode:
            raise RuntimeError(
                f"{platform} KICS failed (exit {completed.returncode}):\n"
                f"{completed.stdout}\n{completed.stderr}\nReport: {report}"
            )

    assert report["kics_version"] == "v2.2.3", report["kics_version"]
    assert report["queries_total"] == 1, report
    assert report["queries_failed_to_execute"] == 0, report
    assert report["files_failed_to_scan"] == 0, report
    assert report["files_parsed"] == 2, report
    assert report["total_counter"] == len(EXPECTED[platform]), report
    query_result = report["queries"][0]
    query_id = TF_ID if platform == "terraform" else ANSIBLE_ID
    assert query_result["query_id"] == query_id, query_result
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
    assert sorted(actual) == sorted(EXPECTED[platform]), actual
    assert all(
        "fixture-secret-not-reported" not in finding["actual_value"]
        for finding in query_result["files"]
    )
    expected_file = query / "test" / "positive_expected_result.json"
    expected_positive = json.loads(expected_file.read_text())
    positive = [
        {
            "queryName": query_result["query_name"],
            "severity": "INFO",
            "line": line,
            "fileName": filename,
        }
        for filename, line, _, _ in EXPECTED[platform]
        if filename.startswith("positive.")
    ]
    assert expected_positive == positive, expected_positive
    print(
        f"{platform}: files={report['files_parsed']} findings={report['total_counter']} "
        f"query={query_result['query_id']}"
    )


if __name__ == "__main__":
    scan("terraform")
    scan("ansible")
