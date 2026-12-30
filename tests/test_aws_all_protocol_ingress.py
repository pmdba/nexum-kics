#!/usr/bin/env python3
"""Exercise AWS ingress separation review in the pinned KICS container."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_DIR = "aws/all_protocol_ingress_separation_review"


def tf(line, name, protocol, configuration):
    return (
        line,
        f"aws_vpc_security_group_ingress_rule[{name}]",
        f"Ingress protocol={protocol}; configuration={configuration}. "
        "Traffic roles and effective separation require review.",
    )


def ansible(line, name, suffix, message, module="amazon.aws.ec2_security_group", state="present"):
    return (
        line,
        f"name={{{{{name}}}}}.{{{{{module}}}}}.{suffix}",
        f"{message}; task state={state}. Traffic roles and effective separation require review.",
    )


DECLARED = "statically declared"
CASES = {
    "terraform": {
        "id": "d7817d9d-4fa4-4b28-bcc5-b32f915c7a34",
        "files": 11,
        "expected": {
            "positive.tf": [tf(1, "all", "all", DECLARED)],
            "numeric.tf": [tf(1, "numeric", "all", DECLARED)],
            "missing.tf": [tf(1, "missing", "not declared", "unknown")],
            "null.tf": [tf(1, "null", "not declared", "unknown")],
            "unknown.tf": [tf(5, "unknown", "unknown", "unknown")],
            "invalid.tf": [tf(1, "invalid", "unknown", "unknown")],
            "invalid_ports.tf": [tf(1, "invalid_ports", "all", "unknown")],
            "multiple.tf": [tf(1, "first", "all", DECLARED), tf(5, "second", "all", DECLARED)],
        },
    },
    "ansible": {
        "id": "cdc7aae5-7b9f-4db6-9f8f-787ca04c5b33",
        "files": 16,
        "expected": {
            "positive.yaml": [ansible(11, "Configure all protocols", "rules[0]", "Ingress protocol=all")],
            "minus_one.yaml": [ansible(9, "Configure minus one", "rules[0]", "Ingress protocol=all")],
            "numeric.yaml": [ansible(9, "Configure numeric minus one", "rules[0]", "Ingress protocol=all")],
            "short_name.yaml": [ansible(9, "Configure short name", "rules[0]", "Ingress protocol=all", "ec2_security_group")],
            "unknown.yaml": [ansible(9, "Configure unknown protocol", "rules[0]", "Ingress protocol=unknown")],
            "null.yaml": [ansible(9, "Configure null protocol", "rules[0]", "Ingress protocol=unknown")],
            "unknown_rules.yaml": [ansible(6, "Configure unknown rules", "rules", "Ingress rules=unknown")],
            "unknown_item.yaml": [ansible(6, "Configure unknown item", "rules", "Ingress rules=unknown")],
            "unknown_state.yaml": [ansible(10, "Configure unknown state", "rules[0]", "Ingress protocol=all", state="{{ desired_state }}")],
            "multiple.yaml": [
                ansible(9, "Configure two rules", "rules[0]", "Ingress protocol=all"),
                ansible(11, "Configure two rules", "rules[1]", "Ingress protocol=all"),
            ],
            "mixed.yaml": [
                ansible(6, "Configure mixed rules", "rules", "Ingress rules=unknown"),
                ansible(9, "Configure mixed rules", "rules[0]", "Ingress protocol=all"),
            ],
        },
    },
}


def scan(technology, query_path):
    with tempfile.TemporaryDirectory(prefix="kics-aws-ingress-") as output:
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", f"/queries/{technology}/{QUERY_DIR}/test",
            "-q", query_path,
            "-t", technology.title(),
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
        return json.loads((Path(output) / "results.json").read_text())


def run_case(technology, case):
    report = scan(technology, f"/queries/{technology}/{QUERY_DIR}")
    assert report["kics_version"] == "v2.2.3", report["kics_version"]
    assert report["queries_total"] == 1, report
    assert report["queries_failed_to_execute"] == 0, report
    assert report["files_failed_to_scan"] == 0, report
    assert report["files_parsed"] == case["files"], report["files_parsed"]
    assert report["total_counter"] == sum(map(len, case["expected"].values())), report
    assert len(report["queries"]) == 1, report["queries"]
    query = report["queries"][0]
    assert query["query_id"] == case["id"], query
    assert query["severity"] == "INFO", query
    actual = {}
    for item in query["files"]:
        actual.setdefault(Path(item["file_name"]).name, []).append(
            (item["line"], item["search_key"], item["actual_value"])
        )
    assert set(actual) == set(case["expected"]), (actual, case["expected"])
    for filename, findings in case["expected"].items():
        assert sorted(actual[filename]) == sorted(findings), (filename, actual[filename])
    extension = "tf" if technology == "terraform" else "yaml"
    expected_file = ROOT / "queries" / technology / QUERY_DIR / "test/positive_expected_result.json"
    assert json.loads(expected_file.read_text()) == [{
        "queryName": query["query_name"],
        "severity": query["severity"],
        "line": actual[f"positive.{extension}"][0][0],
        "fileName": f"positive.{extension}",
    }]
    combined = scan(technology, "/queries")
    assert combined["queries_failed_to_execute"] == 0, combined
    assert combined["files_failed_to_scan"] == 0, combined
    assert combined["files_parsed"] == case["files"], combined
    counts = {item["query_id"]: len(item["files"]) for item in combined["queries"]}
    assert counts[case["id"]] == sum(map(len, case["expected"].values())), counts
    print(f"AWS {technology} ingress: {report['files_parsed']} files, {report['total_counter']} review findings")


if __name__ == "__main__":
    for technology, case in CASES.items():
        run_case(technology, case)
