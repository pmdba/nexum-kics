#!/usr/bin/env python3
"""Verify OCI intrusion-inspection review fixtures with pinned KICS."""

import importlib.util
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "boundary_runner", Path(__file__).with_name("test_aws_boundary_protocols.py")
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

QUERY_DIR = "oci/nip_intrusion_inspection_review"
T_RESOURCE = "oci_network_firewall_network_firewall_policy_security_rule"
A_MODULE = "oracle.oci.oci_network_firewall_policy"
A_SHORT = "oci_network_firewall_policy"
SUFFIX = "NIP V-251338 and V-251367 applicability, DPI capability, monitored traffic and effective deployment require review."


def terraform_expected(filename, line, name, action, inspection):
    return (
        filename, line, f"{T_RESOURCE}[{name}]",
        f"OCI Network Firewall rule action={action}; inspection={inspection}. {SUFFIX}",
    )


def ansible_expected(filename, line, name, module, index, action, inspection, state):
    return (
        filename, line, f"name={{{{{name}}}}}.{{{{{module}}}}}.security_rules[{index}]",
        f"OCI Network Firewall rule action={action}; inspection={inspection}; task state={state}. {SUFFIX}",
    )


T_EXPECTED = [
    terraform_expected("positive.tf", 1, "detect", "inspect", "intrusion_detection"),
    terraform_expected("positive.tf", 9, "prevent", "inspect", "intrusion_prevention"),
    terraform_expected("dynamic.tf", 1, "dynamic", "unknown", "unknown"),
    terraform_expected("unknown.tf", 1, "unknown_action", "unknown", "unknown"),
    terraform_expected("unknown.tf", 8, "unknown_inspection", "inspect", "unknown"),
    terraform_expected("unknown.tf", 16, "missing_action", "unknown", "unknown"),
    terraform_expected("unknown.tf", 22, "null_inspection", "inspect", "unknown"),
    terraform_expected("unknown.tf", 30, "null_action", "unknown", "unknown"),
    terraform_expected("unknown.tf", 37, "missing_inspection", "inspect", "unknown"),
]
A_EXPECTED = [
    ansible_expected("positive.yaml", 8, "Configure detection", A_MODULE, 0, "inspect", "intrusion_detection", "present (default)"),
    ansible_expected("positive.yaml", 16, "Configure prevention", A_SHORT, 0, "inspect", "intrusion_prevention", "present"),
    ansible_expected("dynamic.yaml", 11, "Dynamic rule element", A_SHORT, 0, "unknown", "unknown", "present (default)"),
    ("dynamic.yaml", 7, f"name={{{{Dynamic rules}}}}.{{{{{A_SHORT}}}}}.security_rules", f"OCI Network Firewall security rules are unresolved; task state=present (default). {SUFFIX}"),
    ("dynamic.yaml", 14, f"name={{{{Null rules}}}}.{{{{{A_SHORT}}}}}.security_rules", f"OCI Network Firewall security rules are unresolved; task state=present (default). {SUFFIX}"),
    ansible_expected("unknown.yaml", 8, "Unknown fields", A_MODULE, 0, "unknown", "unknown", "present (default)"),
    ansible_expected("unknown.yaml", 11, "Unknown fields", A_MODULE, 1, "unknown", "unknown", "present (default)"),
    ansible_expected("unknown.yaml", 14, "Unknown fields", A_MODULE, 2, "unknown", "unknown", "present (default)"),
    ansible_expected("unknown.yaml", 16, "Unknown fields", A_MODULE, 3, "inspect", "unknown", "present (default)"),
    ansible_expected("unknown.yaml", 20, "Unknown fields", A_MODULE, 4, "inspect", "unknown", "present (default)"),
    ansible_expected("unknown.yaml", 24, "Unknown fields", A_MODULE, 5, "inspect", "unknown", "present (default)"),
    ansible_expected("unknown.yaml", 31, "Unknown state", A_SHORT, 0, "inspect", "intrusion_prevention", "unknown"),
]


def main():
    runner.QUERY_DIR = QUERY_DIR
    for technology, query_id, expected in (
        ("terraform", "6af11c6b-1253-4edc-94f8-7853e1833a4d", T_EXPECTED),
        ("ansible", "a7e625f5-4ea0-44a7-b734-296123755ed0", A_EXPECTED),
    ):
        report = runner.scan(technology, f"/queries/{technology}/{QUERY_DIR}")
        assert report["kics_version"] == "v2.2.3"
        assert report["queries_total"] == 1
        assert report["queries_failed_to_execute"] == report["files_failed_to_scan"] == 0
        assert report["files_parsed"] == 4
        assert report["total_counter"] == len(expected)
        query = report["queries"][0]
        assert query["query_id"] == query_id and query["severity"] == "INFO"
        actual = [
            (Path(f["file_name"]).name, f["line"], f["search_key"], f["actual_value"])
            for f in query["files"]
        ]
        assert sorted(actual) == sorted(expected), (technology, actual, expected)
        fixture = runner.ROOT / "queries" / technology / QUERY_DIR / "test/positive_expected_result.json"
        positive = json.loads(fixture.read_text())
        assert positive == [
            {"queryName": query["query_name"], "severity": "INFO", "line": line, "fileName": filename}
            for filename, line, _, _ in expected if filename.startswith("positive.")
        ]
        print(f"NIP V-251338/V-251367 {technology}: {report['files_parsed']} fixtures, {report['total_counter']} findings")


if __name__ == "__main__":
    main()
