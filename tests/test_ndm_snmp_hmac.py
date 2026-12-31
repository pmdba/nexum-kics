#!/usr/bin/env python3
"""Verify NDM V-202111 SNMP authentication review fixtures with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
TF_ID = "2aa70fe8-00c5-46a8-84e1-295dcafadb17"
ANSIBLE_ID = "9e3169bd-e564-40b9-ac5e-9d0294f88649"
TF_SUFFIX = (
    "NDM V-202111 declaration review only; FIPS validation, crypto-module "
    "mode, product applicability, effective SNMP access and deployed state "
    "require external evidence. Terraform expressions and dynamic blocks "
    "are not evaluated."
)
ANSIBLE_SUFFIX = (
    "NDM V-202111 declaration review only; FIPS validation, crypto-module "
    "mode, product applicability, effective SNMP access and deployed state "
    "require external evidence. Task loops, dynamic includes, templates and "
    "command strings are not expanded."
)
EXPECTED = {
    "terraform": [
        (
            "positive.tf", 1,
            "iosxe_snmp_server[sha_user].SNMP authentication review",
            f'SNMP user declarations=1 literal entries; per-user authentication fields=["v3_auth_algorithm=declared sha; v3_auth_sha2=declared 256"]. {TF_SUFFIX}',
        ),
        (
            "positive.tf", 10,
            "nxos_snmp[sha2_user].SNMP authentication review",
            f'SNMP user declarations=2 literal entries; per-user authentication fields=["authentication_type=declared sha-256", "authentication_type=declared md5"]. {TF_SUFFIX}',
        ),
        (
            "unknown.tf", 1,
            "iosxe_snmp_server[missing_users].SNMP authentication review",
            f"SNMP user declarations=not declared; per-user authentication fields=not declared. {TF_SUFFIX}",
        ),
        (
            "unknown.tf", 3,
            "iosxe_snmp_server[expression_algorithm].SNMP authentication review",
            f'SNMP user declarations=1 literal entries; per-user authentication fields=["v3_auth_algorithm=unknown; v3_auth_sha2=not declared"]. {TF_SUFFIX}',
        ),
        (
            "unknown.tf", 10,
            "iosxe_snmp_server[null_users].SNMP authentication review",
            f"SNMP user declarations=unknown (null, expression or unsupported collection shape); per-user authentication fields=unknown. {TF_SUFFIX}",
        ),
        (
            "unknown.tf", 14,
            "nxos_snmp[null_users].SNMP authentication review",
            f"SNMP user declarations=unknown (null, expression or unsupported collection shape); per-user authentication fields=unknown. {TF_SUFFIX}",
        ),
        (
            "unknown.tf", 18,
            "iosxe_snmp_server[dynamic_users].SNMP authentication review",
            f"SNMP user declarations=not declared; per-user authentication fields=not declared. {TF_SUFFIX}",
        ),
    ],
    "ansible": [
        (
            "positive.yaml", 5,
            "name={{IOS SNMP user with SHA-2 authentication}}.{{cisco.ios.ios_snmp_server}}",
            f'SNMP user declarations=1 literal entries; per-user authentication fields=["algorithm=declared sha-2; auth_option=declared 256"]; task loop=not declared. {ANSIBLE_SUFFIX}',
        ),
        (
            "positive.yaml", 15,
            "name={{NX-OS SNMPv3 auth user}}.{{nxos_snmp_server}}",
            f'SNMP user declarations=1 literal entries; per-user authentication fields=["algorithm=declared sha-256; auth_option=not declared"]; task loop=not declared. {ANSIBLE_SUFFIX}',
        ),
        (
            "positive.yaml", 25,
            "name={{EOS SNMP user auth and localized declarations}}.{{arista.eos.eos_snmp_server}}",
            f'SNMP user declarations=1 literal entries; per-user authentication fields=["auth.algorithm=declared hmac-sha-256; localized.algorithm=declared hmac-sha-256"]; task loop=not declared. {ANSIBLE_SUFFIX}',
        ),
        (
            "positive.yaml", 36,
            "name={{Junos USM user auth declaration}}.{{junipernetworks.junos.junos_snmp_server}}",
            f'SNMP user declarations=1 literal entries; per-user authentication fields=["authentication_md5=not declared; authentication_sha=declared (value withheld); authentication_none=not declared"]; task loop=not declared. {ANSIBLE_SUFFIX}',
        ),
        (
            "positive.yaml", 45,
            "name={{VyOS trap-target user auth declaration}}.{{vyos.vyos.vyos_snmp_server}}",
            f'SNMP user declarations=1 literal entries; per-user authentication fields=["trap-target authentication.type=declared sha"]; task loop=not declared. {ANSIBLE_SUFFIX}',
        ),
        (
            "unknown.yaml", 5,
            "name={{IOS module without user settings}}.{{ios_snmp_server}}",
            f"SNMP user declarations=not declared; per-user authentication fields=not declared; task loop=not declared. {ANSIBLE_SUFFIX}",
        ),
        (
            "unknown.yaml", 9,
            "name={{Templated NX-OS auth users}}.{{cisco.nxos.nxos_snmp_server}}",
            f"SNMP user declarations=unknown (null, template or unsupported collection shape); per-user authentication fields=unknown; task loop=not declared. {ANSIBLE_SUFFIX}",
        ),
        (
            "unknown.yaml", 15,
            "name={{Null EOS user collection}}.{{eos_snmp_server}}",
            f"SNMP user declarations=unknown (null, template or unsupported collection shape); per-user authentication fields=unknown; task loop=not declared. {ANSIBLE_SUFFIX}",
        ),
        (
            "unknown.yaml", 20,
            "name={{Junos users use a task loop}}.{{junos_snmp_server}}",
            f'SNMP user declarations=1 literal entries; per-user authentication fields=["authentication_md5=unknown; authentication_sha=not declared; authentication_none=not declared"]; task loop=declared; not expanded. {ANSIBLE_SUFFIX}',
        ),
    ],
}


def scan(platform):
    query = ROOT / "queries" / platform / "cisco" / "ndm_snmp_hmac_review"
    with tempfile.TemporaryDirectory(prefix="kics-ndm-snmp-hmac-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", f"/queries/{platform}/cisco/ndm_snmp_hmac_review/test",
            "-q", f"/queries/{platform}/cisco/ndm_snmp_hmac_review",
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
