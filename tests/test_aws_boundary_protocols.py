#!/usr/bin/env python3
"""Exercise AWS boundary protocol review in pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_DIR = "aws/boundary_protocol_review"


def tf(line, name, direction, protocol, configuration):
    resource = f"aws_vpc_security_group_{'ingress' if direction == 'inbound' else 'egress'}_rule"
    return (
        line,
        f"{resource}[{name}]",
        f"Direction={direction}; protocol={protocol}; configuration={configuration}. "
        "BCAP/ICAP applicability and effective security stack require review.",
    )


def ansible(line, name, suffix, direction, detail, module="amazon.aws.ec2_security_group", state="present"):
    return (
        line,
        f"name={{{{{name}}}}}.{{{{{module}}}}}.{suffix}",
        f"Direction={direction}; {detail}; task state={state}. "
        "BCAP/ICAP applicability and effective security stack require review.",
    )


DECLARED = "statically declared"
CASES = {
    "terraform": {
        "id": "f8105c4b-8010-4698-bb52-4d2e6501e0d1",
        "files": 11,
        "expected": {
            "positive.tf": [tf(1, "inbound", "inbound", "all", DECLARED)],
            "egress.tf": [tf(1, "outbound", "outbound", "all", DECLARED)],
            "numeric.tf": [tf(1, "numeric", "outbound", "all", DECLARED)],
            "missing.tf": [tf(1, "missing", "inbound", "not declared", "unknown")],
            "null.tf": [tf(1, "null", "outbound", "not declared", "unknown")],
            "unknown.tf": [tf(5, "unknown", "outbound", "unknown", "unknown")],
            "invalid.tf": [tf(1, "invalid", "inbound", "unknown", "unknown")],
            "invalid_ports.tf": [tf(1, "invalid_ports", "outbound", "all", "unknown")],
            "multiple.tf": [
                tf(1, "first", "inbound", "all", DECLARED),
                tf(5, "second", "outbound", "all", DECLARED),
            ],
        },
    },
    "ansible": {
        "id": "a129d7c6-4902-4a45-aa7e-fb5e69f453e5",
        "files": 18,
        "expected": {
            "positive.yaml": [ansible(9, "Configure ingress", "rules[0]", "inbound", "protocol=all")],
            "egress.yaml": [ansible(10, "Configure egress", "rules_egress[0]", "outbound", "protocol=all")],
            "alias.yaml": [ansible(10, "Configure alias", "egress_rules[0]", "outbound", "protocol=all")],
            "missing.yaml": [
                ansible(6, "Configure group", "rules", "inbound", "rules=not declared"),
                ansible(6, "Configure group", "rules_egress", "outbound", "rules=not declared"),
            ],
            "null.yaml": [
                ansible(6, "Configure null rules", "rules", "inbound", "rules=unknown"),
                ansible(6, "Configure null rules", "rules_egress", "outbound", "rules=unknown"),
            ],
            "unknown.yaml": [ansible(10, "Configure unknown protocol", "rules_egress[0]", "outbound", "protocol=unknown")],
            "null_protocol.yaml": [ansible(9, "Configure null protocol", "rules[0]", "inbound", "protocol=unknown")],
            "unknown_rules.yaml": [ansible(6, "Configure unknown list", "rules_egress", "outbound", "rules=unknown")],
            "unknown_item.yaml": [ansible(6, "Configure unknown item", "rules_egress", "outbound", "rules=unknown")],
            "mixed.yaml": [
                ansible(6, "Configure mixed rules", "rules", "inbound", "rules=unknown"),
                ansible(9, "Configure mixed rules", "rules[0]", "inbound", "protocol=all"),
            ],
            "conflict.yaml": [ansible(6, "Configure conflicting aliases", "rules_egress", "outbound", "rules=unknown")],
            "unknown_state.yaml": [
                ansible(11, "Configure unknown state", "rules_egress[0]", "outbound", "protocol=all", state="{{ desired_state }}")
            ],
            "multiple.yaml": [
                ansible(9, "Configure both directions", "rules[0]", "inbound", "protocol=all", "ec2_security_group"),
                ansible(12, "Configure both directions", "rules_egress[0]", "outbound", "protocol=all", "ec2_security_group"),
            ],
            "multiple_tasks.yaml": [
                ansible(9, "Configure rules", "rules[0]", "inbound", "protocol=all"),
                ansible(15, "Configure rules", "rules[0]", "inbound", "protocol=all"),
            ],
        },
    },
}


def scan(technology, query_path):
    with tempfile.TemporaryDirectory(prefix="kics-aws-boundary-") as output:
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


def run_case(technology, case, label="AWS boundary"):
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
    expected_positive = json.loads(expected_file.read_text())
    assert len(expected_positive) == 1, expected_positive
    expected_item = expected_positive[0]
    assert expected_item["queryName"] == query["query_name"], expected_item
    assert expected_item["severity"] == query["severity"], expected_item
    assert expected_item["fileName"] == f"positive.{extension}", expected_item
    assert expected_item["line"] in {
        finding[0] for finding in actual[f"positive.{extension}"]
    }, expected_item
    combined = scan(technology, "/queries")
    assert combined["queries_failed_to_execute"] == 0, combined
    assert combined["files_failed_to_scan"] == 0, combined
    assert combined["files_parsed"] == case["files"], combined
    counts = {item["query_id"]: len(item["files"]) for item in combined["queries"]}
    assert counts[case["id"]] == sum(map(len, case["expected"].values())), counts
    print(f"{label} {technology}: {report['files_parsed']} files, {report['total_counter']} review findings")


if __name__ == "__main__":
    for technology, case in CASES.items():
        run_case(technology, case)
