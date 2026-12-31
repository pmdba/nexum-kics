#!/usr/bin/env python3
"""Verify RHEL 9 package-update intent review results with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "e0f3dd32-ca09-4bca-8fdc-878121521579"
QUERY_NAME = "RHEL 9 Guarded Package Update Intent Review"
SUFFIX = (
    "This is a declaration review only; it does not establish available updates, "
    "installed versions, task execution, host identity, organizational patch "
    "frequency, applicability or compliance."
)
SEARCH_KEY = "V-257778 RHEL-09-211015 package update declaration review"
EXPECTED_VALUE = "Review the declared RHEL 9 package-update intent for V-257778"
EXPECTED = [
    (
        "positive.yaml",
        2,
        "ansible.builtin.dnf",
        "Review all DNF security updates",
        "packages=declared literal *; state=declared latest; "
        "security=declared true; download_only=declared false; "
        "generic package backend=explicit module=ansible.builtin.dnf; "
        "task loop=not declared",
    ),
    (
        "positive.yaml",
        12,
        "yum",
        "Review targeted yum-alias update loop",
        "packages=declared pkglist alias list; elements not expanded; "
        "state=declared latest; security=declared false; download_only=declared true; "
        "generic package backend=explicit module=yum; task loop=declared; not expanded",
    ),
    (
        "positive.yaml",
        27,
        "ansible.builtin.dnf5",
        "Review DNF5 wildcard update with omitted options",
        "packages=declared literal *; state=declared latest; "
        "security=not declared; documented default=false; not inferred; "
        "download_only=not declared; documented default=false; not inferred; "
        "generic package backend=explicit module=ansible.builtin.dnf5; "
        "task loop=not declared",
    ),
    (
        "positive.yaml",
        33,
        "ansible.builtin.package",
        "Review generic package update with explicit backend",
        "packages=declared literal *; state=declared latest; "
        "security=not exposed by the generic package schema; security scope unknown; "
        "download_only=not exposed by the generic package schema; "
        "generic package backend=declared dnf; task loop=not declared",
    ),
    (
        "unknown.yaml",
        2,
        "dnf",
        "DNF state is templated",
        "packages=declared literal *; state=unknown (null, non-string or templated state); "
        "security=unknown (null, non-boolean or templated value); "
        "download_only=not declared; documented default=false; not inferred; "
        "generic package backend=explicit module=dnf; task loop=not declared",
    ),
    (
        "unknown.yaml",
        20,
        "ansible.builtin.dnf5",
        "DNF5 null state with wildcard target",
        "packages=declared literal *; "
        "state=unknown (null, non-string or templated state); "
        "security=unknown (null, non-boolean or templated value); "
        "download_only=not declared; documented default=false; not inferred; "
        "generic package backend=explicit module=ansible.builtin.dnf5; "
        "task loop=not declared",
    ),
    (
        "unknown.yaml",
        29,
        "ansible.builtin.dnf5",
        "DNF5 latest state with null target",
        "packages=unknown (null, non-string or templated package target); "
        "state=declared latest; "
        "security=not declared; documented default=false; not inferred; "
        "download_only=not declared; documented default=false; not inferred; "
        "generic package backend=explicit module=ansible.builtin.dnf5; "
        "task loop=not declared",
    ),
    (
        "unknown.yaml",
        37,
        "package",
        "Generic package backend and target are dynamic",
        "packages=unknown (null, non-string or templated package target); "
        "state=declared latest; "
        "security=not exposed by the generic package schema; security scope unknown; "
        "download_only=not exposed by the generic package schema; "
        "generic package backend=unknown (null, non-string or templated value); "
        "task loop=not declared",
    ),
]


def scan():
    query = ROOT / "queries" / "ansible" / "redhat" / (
        "rhel9_package_update_intent_review"
    )
    with tempfile.TemporaryDirectory(prefix="kics-rhel9-package-updates-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/queries/ansible/redhat/rhel9_package_update_intent_review/test",
            "-q", "/queries/ansible/redhat/rhel9_package_update_intent_review",
            "-t", "Ansible",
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
                f"KICS did not write a report (exit {completed.returncode}):\n"
                f"{completed.stdout}\n{completed.stderr}"
            )
        report = json.loads(report_path.read_text())
        if completed.returncode:
            raise RuntimeError(
                f"KICS failed (exit {completed.returncode}):\n"
                f"{completed.stdout}\n{completed.stderr}\nReport: {report}"
            )

    assert report["kics_version"] == "v2.2.3", report["kics_version"]
    assert report["queries_total"] == 1, report
    assert report["queries_failed_to_execute"] == 0, report
    assert report["files_failed_to_scan"] == 0, report
    assert report["files_parsed"] == 2, report
    assert report["total_counter"] == len(EXPECTED), report
    result = report["queries"][0]
    assert result["query_id"] == QUERY_ID, result
    assert result["query_name"] == QUERY_NAME, result
    assert result["severity"] == "INFO", result
    actual = [
        (
            Path(finding["file_name"]).name,
            finding["line"],
            finding["search_line"],
            finding["resource_type"],
            finding["resource_name"],
            finding["search_key"],
            finding["expected_value"],
            finding["actual_value"],
        )
        for finding in result["files"]
    ]
    expected = [
        (
            filename,
            line,
            line,
            resource_type,
            resource_name,
            SEARCH_KEY,
            EXPECTED_VALUE,
            f"{actual_value}. {SUFFIX}",
        )
        for (
            filename,
            line,
            resource_type,
            resource_name,
            actual_value,
        ) in EXPECTED
    ]
    assert sorted(actual) == sorted(expected), actual
    for fixture_name in ("positive", "unknown"):
        expected_json = json.loads(
            (query / "test" / f"{fixture_name}_expected_result.json").read_text()
        )
        fixture_expected = [
            (filename, line)
            for filename, line, _, _, _ in EXPECTED
            if filename == f"{fixture_name}.yaml"
        ]
        assert expected_json == [
            {
                "queryName": QUERY_NAME,
                "severity": "INFO",
                "line": line,
                "fileName": filename,
            }
            for filename, line in fixture_expected
        ]
    print(
        f"Ansible: files={report['files_parsed']} findings={report['total_counter']} "
        f"query={result['query_id']}"
    )


if __name__ == "__main__":
    scan()
