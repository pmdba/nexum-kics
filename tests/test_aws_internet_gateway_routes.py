#!/usr/bin/env python3
"""Exercise Terraform and Ansible internet-gateway route review in KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_DIR = "aws/internet_gateway_default_route_review"


def tf(line, name, destination):
    return (
        line,
        f"aws_route[{name}]",
        f"Internet gateway target=declared; destination={destination}. "
        "Application scope, effective routing and CAP/VDSS traversal require review.",
    )


def ansible(line, name, index, destination, module="amazon.aws.ec2_vpc_route_table", state="present"):
    return (
        line,
        f"name={{{{{name}}}}}.{{{{{module}}}}}.routes[{index}]",
        f"Internet gateway target=declared; destination={destination}; task state={state}. "
        "Application scope, effective routing and CAP/VDSS traversal require review.",
    )


CASES = {
    "terraform": {
        "id": "e806f054-0f68-4ad8-83e8-a3b4f20f04d9",
        "files": 14,
        "expected": {
            "positive.tf": [tf(1, "ipv4", "default IPv4")],
            "ipv6.tf": [tf(1, "ipv6", "default IPv6")],
            "ipv6_expanded.tf": [tf(1, "ipv6_expanded", "default IPv6")],
            "reference.tf": [tf(1, "reference", "default IPv4")],
            "unknown.tf": [tf(5, "unknown", "unknown")],
            "missing.tf": [tf(1, "missing", "unknown")],
            "null.tf": [tf(1, "null", "unknown")],
            "prefix.tf": [tf(1, "prefix", "unknown")],
            "invalid.tf": [tf(1, "invalid", "unknown")],
            "wrong_family.tf": [tf(1, "wrong_family", "unknown")],
            "conflict.tf": [tf(1, "conflict", "unknown")],
            "multiple.tf": [tf(1, "first", "default IPv4"), tf(6, "second", "default IPv6")],
        },
    },
    "ansible": {
        "id": "45552ebc-60e8-485e-802d-554b673bb959",
        "files": 14,
        "expected": {
            "positive.yaml": [ansible(9, "Configure route", 0, "default IPv4")],
            "ipv6.yaml": [ansible(9, "Configure IPv6", 0, "default IPv6")],
            "ipv6_expanded.yaml": [ansible(9, "Configure expanded IPv6", 0, "default IPv6")],
            "short_name.yaml": [ansible(9, "Configure short name", 0, "default IPv4", "ec2_vpc_route_table")],
            "unknown.yaml": [ansible(9, "Configure unknown destination", 0, "unknown")],
            "missing.yaml": [ansible(9, "Configure missing destination", 0, "unknown")],
            "null.yaml": [ansible(9, "Configure null destination", 0, "unknown")],
            "invalid.yaml": [ansible(9, "Configure invalid destination", 0, "unknown")],
            "unknown_state.yaml": [ansible(10, "Configure unknown state", 0, "default IPv4", state="{{ desired_state }}")],
            "multiple.yaml": [
                ansible(9, "Configure two routes", 0, "default IPv4"),
                ansible(11, "Configure two routes", 1, "default IPv6"),
            ],
            "multiple_tasks.yaml": [
                ansible(9, "Configure route", 0, "default IPv4"),
                ansible(15, "Configure route", 0, "default IPv6"),
            ],
        },
    },
}


def scan(technology, query_path):
    with tempfile.TemporaryDirectory(prefix="kics-aws-internet-route-") as output:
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
    print(f"AWS {technology} routes: {report['files_parsed']} files, {report['total_counter']} review findings")


if __name__ == "__main__":
    for technology, case in CASES.items():
        run_case(technology, case)
