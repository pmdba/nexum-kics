#!/usr/bin/env python3
"""Verify NDM remote-log declaration review fixtures with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
TF_ID = "e4d09706-4aaf-4775-b6af-dff21eee14e5"
ANSIBLE_ID = "3fa39e8a-4c7a-4195-aeb2-e9b275fcac90"
TF_SUFFIX = (
    "NDM V-202127/V-213467 declaration count only; audit content, separate-system "
    "status, centrality, boundary-device applicability, alert forwarding, effective "
    "delivery and deployed state require external evidence. Dynamic Terraform "
    "blocks are not expanded."
)
ANSIBLE_SUFFIX = (
    "NDM V-202127/V-213467 declaration count only; audit content, separate-system "
    "status, centrality, boundary-device applicability, alert forwarding, effective "
    "delivery and deployed state require external evidence. Dynamic task expansion "
    "is not evaluated."
)
EXPECTED = {
    "terraform": [
        ("positive.tf", 1, "iosxe_logging[ios_logs].remote log destinations",
         f"Remote log destinations=3 literal entries. {TF_SUFFIX}"),
        ("positive.tf", 11, "nxos_logging[nx_logs].remote log destinations",
         f"Remote log destinations=1 literal entries. {TF_SUFFIX}"),
        ("unknown.tf", 1, "iosxe_logging[missing_destinations].remote log destinations",
         f"Remote log destinations=not declared. {TF_SUFFIX}"),
        ("unknown.tf", 3, "iosxe_logging[expression_destinations].remote log destinations",
         f"Remote log destinations=unknown (null, expression or unsupported collection shape). {TF_SUFFIX}"),
        ("unknown.tf", 7, "nxos_logging[null_destinations].remote log destinations",
         f"Remote log destinations=unknown (null, expression or unsupported collection shape). {TF_SUFFIX}"),
        ("unknown.tf", 11, "iosxe_logging[empty_destinations].remote log destinations",
         f"Remote log destinations=0 literal entries. {TF_SUFFIX}"),
        ("unknown.tf", 15, "iosxe_logging[dynamic_destinations].remote log destinations",
         f"Remote log destinations=not declared. {TF_SUFFIX}"),
    ],
    "ansible": [
        ("positive.yaml", 6, "name={{IOS syslog hosts}}.{{cisco.ios.ios_logging_global}}",
         f"Remote log destinations=2 literal entries; task loop=not declared. {ANSIBLE_SUFFIX}"),
        ("positive.yaml", 13, "name={{NX-OS syslog host}}.{{nxos_logging_global}}",
         f"Remote log destinations=1 literal entries; task loop=not declared. {ANSIBLE_SUFFIX}"),
        ("positive.yaml", 19, "name={{EOS global and VRF syslog hosts}}.{{arista.eos.eos_logging_global}}",
         f"Remote log destinations=2 literal entries; task loop=not declared. {ANSIBLE_SUFFIX}"),
        ("unknown.yaml", 6, "name={{No log hosts present}}.{{ios_logging_global}}",
         f"Remote log destinations=not declared; task loop=not declared. {ANSIBLE_SUFFIX}"),
        ("unknown.yaml", 10, "name={{Templated log hosts}}.{{cisco.nxos.nxos_logging_global}}",
         f"Remote log destinations=unknown (null, template or unsupported collection shape); task loop=declared; not expanded. {ANSIBLE_SUFFIX}"),
        ("unknown.yaml", 16, "name={{Null EOS VRF hosts}}.{{eos_logging_global}}",
         f"Remote log destinations=unknown (null, template or unsupported collection shape); task loop=not declared. {ANSIBLE_SUFFIX}"),
    ],
}


def scan(platform):
    query = ROOT / "queries" / platform / "cisco" / "ndm_remote_log_destinations_review"
    with tempfile.TemporaryDirectory(prefix="kics-ndm-remote-logs-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", f"/queries/{platform}/cisco/ndm_remote_log_destinations_review/test",
            "-q", f"/queries/{platform}/cisco/ndm_remote_log_destinations_review",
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
