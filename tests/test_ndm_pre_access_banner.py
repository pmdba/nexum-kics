#!/usr/bin/env python3
"""Verify NDM pre-access banner observations in pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
TF_ID = "8ac3f77b-636b-49cd-8d3a-566bde99d7b6"
ANSIBLE_ID = "83aef5f9-94e2-4638-bc0a-b2a21b843c35"
TF_SUFFIX = (
    "NDM V-202020 approved wording, effective pre-access display, "
    "device applicability and deployed state require review."
)
ANSIBLE_SUFFIX = (
    "NDM V-202020 approved wording and effective pre-access display require review."
)

EXPECTED = {
    "terraform": [
        ("positive.tf", 1, "iosxe_banner[login].login_banner",
         f"Cisco IOS XE login-banner value=literal; resource instances=single declaration. {TF_SUFFIX}"),
        ("unknown.tf", 1, "iosxe_banner[missing].login_banner",
         f"Cisco IOS XE login-banner value=unknown; resource instances=single declaration. {TF_SUFFIX}"),
        ("unknown.tf", 3, "iosxe_banner[null].login_banner",
         f"Cisco IOS XE login-banner value=unknown; resource instances=single declaration. {TF_SUFFIX}"),
        ("unknown.tf", 7, "iosxe_banner[expression].login_banner",
         f"Cisco IOS XE login-banner value=unknown; resource instances=single declaration. {TF_SUFFIX}"),
        ("unknown.tf", 11, "iosxe_banner[dynamic_instances].login_banner",
         f"Cisco IOS XE login-banner value=unknown; resource instances=count/for_each not evaluated. {TF_SUFFIX}"),
    ],
    "ansible": [
        ("positive.yaml", 2, "name={{IOS login banner}}.{{cisco.ios.ios_banner}}.banner",
         f"Network-device cisco.ios.ios_banner banner=login; text=literal; state=present; active=not applicable; loop=not declared. {ANSIBLE_SUFFIX}"),
        ("positive.yaml", 7, "name={{Junos login banner}}.{{junipernetworks.junos.junos_banner}}.banner",
         f"Network-device junipernetworks.junos.junos_banner banner=login; text=unknown; state=present; active=false; loop=not declared. {ANSIBLE_SUFFIX}"),
        ("positive.yaml", 13, "name={{VyOS pre-login banner}}.{{vyos.vyos.vyos_banner}}.banner",
         f"Network-device vyos.vyos.vyos_banner banner=pre-login; text=literal; state=present; active=not applicable; loop=not declared. {ANSIBLE_SUFFIX}"),
        ("unknown.yaml", 2, "name={{Unknown kind}}.{{arista.eos.eos_banner}}.banner",
         "Network-device arista.eos.eos_banner banner type is unknown; text=unknown; state=present; active=not applicable; loop=not declared. NDM V-202020 pre-access applicability and effective display require review."),
        ("unknown.yaml", 7, "name={{Alias with absent state}}.{{ios_banner}}.banner",
         f"Network-device ios_banner banner=login; text=literal; state=absent; active=not applicable; loop=not declared. {ANSIBLE_SUFFIX}"),
        ("unknown.yaml", 13, "name={{Missing banner selector}}.{{cisco.ios.ios_banner}}.banner",
         "Network-device cisco.ios.ios_banner banner type is unknown; text=literal; state=present; active=not applicable; loop=not declared. NDM V-202020 pre-access applicability and effective display require review."),
        ("unknown.yaml", 17, "name={{Null selector and text}}.{{arista.eos.eos_banner}}.banner",
         "Network-device arista.eos.eos_banner banner type is unknown; text=unknown; state=present; active=not applicable; loop=not declared. NDM V-202020 pre-access applicability and effective display require review."),
        ("unknown.yaml", 22, "name={{Dynamic task loop}}.{{vyos.vyos.vyos_banner}}.banner",
         "Network-device vyos.vyos.vyos_banner banner type is unknown; text=unknown; state=present; active=not applicable; loop=declared; not expanded. NDM V-202020 pre-access applicability and effective display require review."),
    ],
}


def scan(platform):
    query = ROOT / "queries" / platform.lower() / "cisco" / "ndm_pre_access_banner_review"
    with tempfile.TemporaryDirectory(prefix="kics-ndm-banner-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", f"/queries/{platform.lower()}/cisco/ndm_pre_access_banner_review/test",
            "-q", f"/queries/{platform.lower()}/cisco/ndm_pre_access_banner_review",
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

    if not report["queries"]:
        raise AssertionError(
            f"{platform} returned no query detail: {report}\n"
            f"{completed.stdout}\n{completed.stderr}"
        )
    query_result = report["queries"][0]
    query_id = TF_ID if platform == "terraform" else ANSIBLE_ID
    assert report["kics_version"] == "v2.2.3", report["kics_version"]
    assert report["queries_total"] == 1, report
    assert report["queries_failed_to_execute"] == 0, report
    assert report["files_failed_to_scan"] == 0, report
    assert report["files_parsed"] == 3, report
    assert report["total_counter"] == len(EXPECTED[platform]), report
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
