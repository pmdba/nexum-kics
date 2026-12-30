#!/usr/bin/env python3
"""Exercise OCI flow-log review queries with the pinned KICS container."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
DISABLED = "Flow log is explicitly disabled"
MISSING = "Flow log enabled state is not declared; effective state is unknown"
UNKNOWN = "Flow log enabled state is unresolved"
CASES = {
    "terraform": {
        "id": "b06ce406-b386-4330-9f6a-c4377c468ce7",
        "files": 10,
        "expected": {
            "positive.tf": [(1, DISABLED, "all", "example-subnet")],
            "missing.tf": [(1, MISSING, "all", "example-subnet")],
            "null.tf": [(1, UNKNOWN, "all", "example-subnet")],
            "unknown.tf": [(5, UNKNOWN, "all", "example-subnet")],
            "unsupported.tf": [(1, UNKNOWN, "all", "example-subnet")],
            "multiple.tf": [(1, DISABLED, "all", "subnet-one"), (16, DISABLED, "vcn", "subnet-two")],
        },
    },
    "ansible": {
        "id": "cbf8d8b6-11e6-433e-af46-14044e5c22c3",
        "files": 12,
        "expected": {
            "positive.yaml": [(3, DISABLED, "all", "example-subnet")],
            "short_name.yaml": [(3, DISABLED, "all", "example-subnet")],
            "missing.yaml": [(3, MISSING, "all", "example-subnet")],
            "null.yaml": [(3, UNKNOWN, "all", "example-subnet")],
            "unknown.yaml": [(3, UNKNOWN, "all", "example-subnet")],
            "unsupported.yaml": [(3, UNKNOWN, "all", "example-subnet")],
            "unknown_state.yaml": [(3, "Task state is unresolved", "all", "example-subnet")],
            "multiple.yaml": [(5, DISABLED, "all", "first"), (13, DISABLED, "vcn", "second")],
        },
    },
}


def run_case(technology, case):
    with tempfile.TemporaryDirectory(prefix="kics-oci-flow-") as output:
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", f"/queries/{technology}/oci/flow_log_enabled_review/test",
            "-q", f"/queries/{technology}/oci/flow_log_enabled_review",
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
                f"{technology} KICS failed ({completed.returncode}):\n"
                f"{completed.stdout}\n{completed.stderr}"
            )
        report = json.loads((Path(output) / "results.json").read_text())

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
    for finding in query["files"]:
        filename = Path(finding["file_name"]).name
        actual.setdefault(filename, []).append((finding["line"], finding["actual_value"]))
    assert set(actual) == set(case["expected"]), (actual, case["expected"])
    for filename, findings in case["expected"].items():
        assert sorted(line for line, _ in actual[filename]) == sorted(item[0] for item in findings)
        for line, status, category, resource in findings:
            message = next(message for actual_line, message in actual[filename] if actual_line == line)
            assert message.startswith(status + ";"), (filename, message)
            assert f"category={category}; resource={resource}." in message, (filename, message)
            assert message.endswith("Other monitoring may exist."), (filename, message)
            if filename == "unknown_state.yaml":
                assert "state={{ desired_state }}" in message, message

    extension = "tf" if technology == "terraform" else "yaml"
    expected_file = (
        ROOT / "queries" / technology / "oci/flow_log_enabled_review/test"
        / "positive_expected_result.json"
    )
    assert json.loads(expected_file.read_text()) == [{
        "queryName": query["query_name"],
        "severity": query["severity"],
        "line": actual[f"positive.{extension}"][0][0],
        "fileName": f"positive.{extension}",
    }]
    print(f"OCI {technology}: {report['files_parsed']} files, {report['total_counter']} review findings")


if __name__ == "__main__":
    for technology, case in CASES.items():
        run_case(technology, case)
