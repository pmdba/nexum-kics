#!/usr/bin/env python3
"""Verify Google application-layer profile review with pinned KICS."""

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

QUERY_DIR = "gcp/nip_dpi_profile_review"
QUERY_ID = "40326601-4aab-4830-88fe-277248f7525c"
RESOURCE = "google_network_security_security_profile"


def expected(filename, line, name, status):
    return (
        filename,
        line,
        f"{RESOURCE}[{name}]",
        f"Google Cloud security profile type={status}. NIP V-251367 applicability, "
        "DPI capability, perimeter traffic and effective deployment require review.",
    )


EXPECTED = [
    expected("positive.tf", 1, "threat", "THREAT_PREVENTION"),
    expected("positive.tf", 6, "url", "URL_FILTERING"),
    expected("positive.tf", 11, "wildfire", "WILDFIRE_ANALYSIS"),
    expected("unknown.tf", 1, "missing", "unknown"),
    expected("unknown.tf", 5, "null", "unknown"),
    expected("unknown.tf", 10, "expression", "unknown"),
    expected("unknown.tf", 15, "invalid", "unknown"),
    expected("dynamic.tf", 1, "dynamic", "unknown"),
]


def main():
    runner.QUERY_DIR = QUERY_DIR
    report = runner.scan("terraform", f"/queries/terraform/{QUERY_DIR}")
    assert report["kics_version"] == "v2.2.3"
    assert report["queries_total"] == 1
    assert report["queries_failed_to_execute"] == report["files_failed_to_scan"] == 0
    assert report["files_parsed"] == 4
    assert report["total_counter"] == len(EXPECTED)
    query = report["queries"][0]
    assert query["query_id"] == QUERY_ID and query["severity"] == "INFO"
    actual = [
        (Path(f["file_name"]).name, f["line"], f["search_key"], f["actual_value"])
        for f in query["files"]
    ]
    assert sorted(actual) == sorted(EXPECTED), actual
    fixture = runner.ROOT / "queries" / "terraform" / QUERY_DIR / "test/positive_expected_result.json"
    assert json.loads(fixture.read_text()) == [
        {"queryName": query["query_name"], "severity": "INFO", "line": line, "fileName": filename}
        for filename, line, _, _ in EXPECTED if filename == "positive.tf"
    ]
    print(f"NIP V-251367 Google Terraform: {report['files_parsed']} fixtures, {report['total_counter']} findings")


if __name__ == "__main__":
    main()
