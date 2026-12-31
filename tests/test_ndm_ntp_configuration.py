#!/usr/bin/env python3
"""Verify NDM NTP declaration review fixtures with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
TF_ID = "a8285704-66c8-4842-9f8f-4c017c58fa2f"
ANSIBLE_ID = "c2b431a6-8c0b-445b-88f9-9bc8c60c0716"
SUFFIX = (
    "NDM V-202112/V-264307/V-264308 declarations only; approved cryptography, "
    "authoritative source, frequency, effective synchronization, applicability "
    "and deployed state require external review."
)
EXPECTED = {
    "terraform": [
        ("positive.tf", 1, "iosxe_ntp[ios_clock].NTP authentication and sources",
         f"NTP authentication=declared true; authentication keys=declared 1 entries; servers=declared 1 entries; peers=declared 0 entries; server_vrfs=not declared; peer_vrfs=not declared; master=not declared. {SUFFIX}"),
        ("positive.tf", 18, "nxos_ntp[nx_clock].NTP authentication and sources",
         f"NTP authentication=declared enabled; authentication keys=not declared; servers=declared 1 entries; peers=not declared; server_vrfs=not declared; peer_vrfs=not declared; master=not declared. {SUFFIX}"),
        ("unknown.tf", 1, "iosxe_ntp[missing_settings].NTP authentication and sources",
         f"NTP authentication=not declared; authentication keys=not declared; servers=not declared; peers=not declared; server_vrfs=not declared; peer_vrfs=not declared; master=not declared. {SUFFIX}"),
        ("unknown.tf", 3, "iosxe_ntp[expression_settings].NTP authentication and sources",
         f"NTP authentication=unknown; authentication keys=not declared; servers=unknown; peers=not declared; server_vrfs=not declared; peer_vrfs=not declared; master=not declared. {SUFFIX}"),
        ("unknown.tf", 8, "nxos_ntp[null_settings].NTP authentication and sources",
         f"NTP authentication=unknown; authentication keys=not declared; servers=unknown; peers=not declared; server_vrfs=not declared; peer_vrfs=not declared; master=not declared. {SUFFIX}"),
        ("unknown.tf", 13, "iosxe_ntp[dynamic_sources].NTP authentication and sources",
         f"NTP authentication=not declared; authentication keys=not declared; servers=not declared; peers=not declared; server_vrfs=not declared; peer_vrfs=not declared; master=not declared. {SUFFIX}"),
    ],
    "ansible": [
        ("positive.yaml", 6, "name={{IOS NTP source with key reference}}.{{cisco.ios.ios_ntp_global}}",
         f"NTP authentication=declared true; authentication keys=declared 1 entries; servers=declared 1 entries; peers=declared 0 entries; master=not declared; task loop=not declared. {SUFFIX}"),
        ("positive.yaml", 18, "name={{NX-OS NTP source with key reference}}.{{nxos_ntp_global}}",
         f"NTP authentication=declared true; authentication keys=declared 1 entries; servers=declared 1 entries; peers=not declared; master=not declared; task loop=not declared. {SUFFIX}"),
        ("positive.yaml", 28, "name={{EOS NTP source}}.{{arista.eos.eos_ntp_global}}",
         f"NTP authentication=declared true; authentication keys=declared 1 entries; servers=declared 1 entries; peers=not declared; master=not declared; task loop=not declared. {SUFFIX}"),
        ("unknown.yaml", 6, "name={{Missing NTP settings}}.{{ios_ntp_global}}",
         f"NTP authentication=not declared; authentication keys=not declared; servers=not declared; peers=not declared; master=not declared; task loop=not declared. {SUFFIX}"),
        ("unknown.yaml", 10, "name={{Templated NX-OS NTP values}}.{{cisco.nxos.nxos_ntp_global}}",
         f"NTP authentication=unknown; authentication keys=not declared; servers=unknown; peers=not declared; master=not declared; task loop=declared; not expanded. {SUFFIX}"),
        ("unknown.yaml", 17, "name={{Null EOS NTP values}}.{{eos_ntp_global}}",
         f"NTP authentication=unknown; authentication keys=not declared; servers=unknown; peers=not declared; master=not declared; task loop=not declared. {SUFFIX}"),
    ],
}


def scan(platform):
    query = ROOT / "queries" / platform / "cisco" / "ndm_ntp_configuration_review"
    with tempfile.TemporaryDirectory(prefix="kics-ndm-ntp-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", f"/queries/{platform}/cisco/ndm_ntp_configuration_review/test",
            "-q", f"/queries/{platform}/cisco/ndm_ntp_configuration_review",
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
    assert report["files_parsed"] == 3, report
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
