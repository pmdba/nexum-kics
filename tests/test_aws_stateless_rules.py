#!/usr/bin/env python3
"""Exercise AWS stateless rule action review with the pinned KICS container."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "1c155001-eb9b-4633-81bc-6bd410b4cad2"


def rule(line, name, index, action, priority):
    return (
        line,
        f"aws_networkfirewall_rule_group[{name}].stateless_rule[{index}]",
        f"Matching rule action={action}; priority={priority}. "
        "Review for NIP V-251368; applicability and effective traffic remain unknown.",
    )


def group(line, name, configuration, group_type):
    return (
        line,
        f"aws_networkfirewall_rule_group[{name}].stateless_configuration",
        f"Stateless rule configuration={configuration}; group type={group_type}. "
        "Review for NIP V-251368; applicability and effective traffic remain unknown.",
    )


EXPECTED = {
    "positive.tf": [rule(8, "pass", 0, "aws:pass", 1)],
    "custom.tf": [rule(18, "custom", 0, "aws:pass", 1)],
    "missing_action.tf": [rule(8, "missing_action", 0, "unknown", 1)],
    "null_action.tf": [rule(8, "null_action", 0, "unknown", 1)],
    "missing_definition.tf": [rule(8, "missing_definition", 0, "unknown", 1)],
    "missing_priority.tf": [rule(8, "missing_priority", 0, "aws:pass", "not declared")],
    "unknown.tf": [rule(12, "unknown", 0, "unknown", 1)],
    "unknown_list.tf": [rule(12, "unknown_list", 0, "unknown", 1)],
    "conflict.tf": [rule(8, "conflict", 0, "unknown", 1)],
    "missing_group.tf": [group(1, "missing_group", "unknown", "STATELESS")],
    "dynamic.tf": [group(5, "dynamic", "unknown", "STATELESS")],
    "dynamic_mixed.tf": [group(5, "dynamic_mixed", "unknown", "STATELESS")],
    "dynamic_definition.tf": [
        group(5, "dynamic_definition", "unknown", "STATELESS"),
        rule(12, "dynamic_definition", 0, "unknown", 1),
    ],
    "unknown_type_literal.tf": [
        group(5, "unknown_type_literal", "statically declared", "unknown"),
        rule(12, "unknown_type_literal", 0, "aws:pass", 1),
    ],
    "multiple.tf": [
        rule(8, "multiple", 0, "aws:pass", 1),
        rule(26, "multiple", 2, "aws:pass", 3),
    ],
    "multiple_groups.tf": [
        rule(8, "first", 0, "aws:pass", 1),
        rule(29, "second", 0, "aws:pass", 2),
    ],
}


def main():
    with tempfile.TemporaryDirectory(prefix="kics-aws-rules-") as output:
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/queries/terraform/aws/network_firewall_stateless_rule_review/test",
            "-q", "/queries/terraform/aws/network_firewall_stateless_rule_review",
            "-t", "Terraform",
            "-o", "/output",
            "--report-formats", "json",
            "--disable-secrets",
            "--ignore-on-exit", "results",
            "--no-progress",
            "--ci",
        ]
        completed = subprocess.run(command, capture_output=True, text=True)
        if completed.returncode:
            raise RuntimeError(
                f"KICS failed ({completed.returncode}):\n"
                f"{completed.stdout}\n{completed.stderr}"
            )
        report = json.loads((Path(output) / "results.json").read_text())

    assert report["kics_version"] == "v2.2.3", report["kics_version"]
    assert report["queries_total"] == 1, report
    assert report["queries_failed_to_execute"] == 0, report
    assert report["files_failed_to_scan"] == 0, report
    assert report["files_parsed"] == 20, report["files_parsed"]
    assert report["total_counter"] == sum(map(len, EXPECTED.values())), report
    assert len(report["queries"]) == 1, report["queries"]
    query = report["queries"][0]
    assert query["query_id"] == QUERY_ID, query
    assert query["severity"] == "INFO", query
    actual = {}
    for finding in query["files"]:
        filename = Path(finding["file_name"]).name
        actual.setdefault(filename, []).append(
            (finding["line"], finding["search_key"], finding["actual_value"])
        )
    assert set(actual) == set(EXPECTED), (actual, EXPECTED)
    for filename, findings in EXPECTED.items():
        assert sorted(actual[filename]) == sorted(findings), (filename, actual[filename])
    expected_file = (
        ROOT / "queries/terraform/aws/network_firewall_stateless_rule_review/test"
        / "positive_expected_result.json"
    )
    assert json.loads(expected_file.read_text()) == [{
        "queryName": query["query_name"],
        "severity": query["severity"],
        "line": actual["positive.tf"][0][0],
        "fileName": "positive.tf",
    }]
    print(f"AWS stateless rules: {report['files_parsed']} files, {report['total_counter']} review findings")


if __name__ == "__main__":
    main()
