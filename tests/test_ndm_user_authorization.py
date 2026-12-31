#!/usr/bin/env python3
"""Verify NDM user-authorization review fixtures with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
TF_ID = "fd867910-c44a-471e-86bf-00731822777a"
ANSIBLE_ID = "3ccc7716-f0c0-4677-9378-ba5ef82719bc"
TF_SUFFIX = (
    "NDM V-202017 role appropriateness, command authorization, AAA delegation "
    "and device applicability require review."
)
ANSIBLE_SUFFIX = (
    "NDM V-202017 role appropriateness, command authorization, AAA delegation "
    "and device applicability require review."
)
EXPECTED = {
    "terraform": [
        ("positive.tf", 1, "iosxe_username[operator].privilege",
         f"Cisco IOS XE username privilege=level 7; resource instances=single declaration. {TF_SUFFIX}"),
        ("positive.tf", 6, "iosxe_username[administrator].privilege",
         f"Cisco IOS XE username privilege=level 15; resource instances=single declaration. {TF_SUFFIX}"),
        ("unknown.tf", 1, "iosxe_username[missing].privilege",
         f"Cisco IOS XE username privilege=unknown; resource instances=single declaration. {TF_SUFFIX}"),
        ("unknown.tf", 5, "iosxe_username[expression].privilege",
         f"Cisco IOS XE username privilege=unknown; resource instances=single declaration. {TF_SUFFIX}"),
        ("unknown.tf", 10, "iosxe_username[null].privilege",
         f"Cisco IOS XE username privilege=unknown; resource instances=single declaration. {TF_SUFFIX}"),
        ("unknown.tf", 15, "iosxe_username[dynamic_instances].privilege",
         f"Cisco IOS XE username privilege=unknown; resource instances=count/for_each not evaluated. {TF_SUFFIX}"),
    ],
    "ansible": [
        ("positive.yaml", 2, "name={{Operator role declaration}}.{{cisco.ios.ios_user}}",
         f"Cisco IOS user privilege=level 7; role/view=unknown; user-list=not declared. {ANSIBLE_SUFFIX}"),
        ("positive.yaml", 7, "name={{Named role}}.{{ios_user}}",
         f"Cisco IOS user privilege=unknown; role/view=declared network-operator; user-list=not declared. {ANSIBLE_SUFFIX}"),
        ("unknown.yaml", 2, "name={{Unknown user privilege and dynamic role list}}.{{cisco.ios.ios_user}}",
         f"Cisco IOS user privilege=unknown; role/view=unknown; user-list=declared; not expanded. {ANSIBLE_SUFFIX}"),
        ("unknown.yaml", 8, "name={{Missing role and privilege}}.{{cisco.ios.ios_user}}",
         f"Cisco IOS user privilege=unknown; role/view=unknown; user-list=not declared. {ANSIBLE_SUFFIX}"),
    ],
}


def scan(platform):
    query = ROOT / "queries" / platform / "cisco" / "ndm_user_authorization_review"
    with tempfile.TemporaryDirectory(prefix="kics-ndm-user-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", f"/queries/{platform}/cisco/ndm_user_authorization_review/test",
            "-q", f"/queries/{platform}/cisco/ndm_user_authorization_review",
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
    if report["queries_failed_to_execute"] or report["files_failed_to_scan"]:
        raise AssertionError(f"{platform} scan errors: {report}")
    assert report["kics_version"] == "v2.2.3", report["kics_version"]
    assert report["queries_total"] == 1, report
    assert report["files_parsed"] == 3, report
    assert report["total_counter"] == len(EXPECTED[platform]), report
    query = report["queries"][0]
    query_id = TF_ID if platform == "terraform" else ANSIBLE_ID
    assert query["query_id"] == query_id and query["severity"] == "INFO", query
    actual = [
        (Path(f["file_name"]).name, f["line"], f["search_key"], f["actual_value"])
        for f in query["files"]
    ]
    assert sorted(actual) == sorted(EXPECTED[platform]), actual
    positive = [
        {
            "queryName": query["query_name"],
            "severity": "INFO",
            "line": line,
            "fileName": filename,
        }
        for filename, line, _, _ in EXPECTED[platform]
        if filename.startswith("positive.")
    ]
    expected_file = (
        ROOT / "queries" / platform / "cisco" / "ndm_user_authorization_review"
        / "test" / "positive_expected_result.json"
    )
    assert json.loads(expected_file.read_text()) == positive
    print(f"{platform}: {report['files_parsed']} fixtures, {report['total_counter']} findings")


if __name__ == "__main__":
    scan("terraform")
    scan("ansible")
