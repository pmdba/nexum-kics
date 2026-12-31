#!/usr/bin/env python3
"""Exercise the AWS stateless-default review queries in the pinned KICS image."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)


def message(packet, fragment, context):
    if context.startswith("task state="):
        return (
            f"Unmatched packets={packet}; unmatched UDP fragments={fragment}; "
            f"{context}. Other IDPS controls may apply."
        )
    return (
        f"Unmatched packets={packet}; unmatched UDP fragments={fragment}; "
        f"{context}. Review AWS Network Firewall actions for NIP V-251368; "
        "this signal does not establish enclave applicability or effective traffic."
    )


STATIC = "dynamic policy=not detected"
STATE = "task state=present"
CASES = {
    "terraform": {
        "id": "c641571b-9cb2-4686-b3d2-9d72d0e86b66",
        "files": 16,
        "expected": {
            "positive.tf": [(1, message("aws:pass", "aws:forward_to_sfe", STATIC))],
            "fragment.tf": [(1, message("aws:drop", "aws:pass", STATIC))],
            "missing.tf": [(1, message("unknown", "aws:drop", STATIC))],
            "null.tf": [(1, message("unknown", "aws:drop", STATIC))],
            "unknown.tf": [(5, message("unknown", "aws:drop", STATIC))],
            "unknown_list.tf": [(5, message("unknown", "aws:drop", STATIC))],
            "conflict.tf": [(1, message("unknown", "aws:forward_to_sfe", STATIC))],
            "no_standard.tf": [(1, message("unknown", "aws:drop", STATIC))],
            "missing_block.tf": [(1, message("unknown", "unknown", STATIC))],
            "dynamic.tf": [(5, message("unknown", "unknown", "dynamic policy=unresolved"))],
            "dynamic_mixed.tf": [(5, message("aws:forward_to_sfe", "aws:drop", "dynamic policy=unresolved"))],
            "multiple.tf": [
                (1, message("aws:pass", "aws:drop", STATIC)),
                (9, message("aws:forward_to_sfe", "aws:pass", STATIC)),
            ],
        },
    },
    "ansible": {
        "id": "50c94d67-8991-45ed-94ce-edb45bb77a3b",
        "files": 16,
        "expected": {
            "positive.yaml": [(3, message("aws:pass", "aws:forward_to_sfe", STATE))],
            "fragment.yaml": [(3, message("aws:drop", "aws:pass", STATE))],
            "short_name.yaml": [(3, message("aws:pass", "aws:drop", STATE))],
            "missing.yaml": [(3, message("unknown", "aws:drop", STATE))],
            "null.yaml": [(3, message("unknown", "aws:drop", STATE))],
            "unknown.yaml": [(3, message("unknown", "aws:drop", STATE))],
            "unknown_list.yaml": [(3, message("unknown", "aws:drop", STATE))],
            "conflict.yaml": [(3, message("unknown", "aws:forward_to_sfe", STATE))],
            "no_standard.yaml": [(3, message("unknown", "aws:drop", STATE))],
            "unknown_state.yaml": [(3, message("aws:drop", "aws:forward_to_sfe", "task state={{ desired_state }}"))],
            "multiple.yaml": [
                (5, message("aws:pass", "aws:drop", STATE)),
                (9, message("aws:drop", "aws:pass", STATE)),
            ],
        },
    },
}


def run_case(technology, case):
    with tempfile.TemporaryDirectory(prefix="kics-aws-policy-") as output:
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", f"/queries/{technology}/aws/network_firewall_stateless_default_review/test",
            "-q", f"/queries/{technology}/aws/network_firewall_stateless_default_review",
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
        assert sorted(actual[filename]) == sorted(findings), (filename, actual[filename])
    extension = "tf" if technology == "terraform" else "yaml"
    expected_file = (
        ROOT / "queries" / technology / "aws/network_firewall_stateless_default_review/test"
        / "positive_expected_result.json"
    )
    assert json.loads(expected_file.read_text()) == [{
        "queryName": query["query_name"],
        "severity": query["severity"],
        "line": actual[f"positive.{extension}"][0][0],
        "fileName": f"positive.{extension}",
    }]
    print(f"AWS {technology}: {report['files_parsed']} files, {report['total_counter']} review findings")


if __name__ == "__main__":
    for technology, case in CASES.items():
        run_case(technology, case)
