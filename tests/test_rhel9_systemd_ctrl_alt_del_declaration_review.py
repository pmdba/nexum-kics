#!/usr/bin/env python3
"""Verify RHEL 9 guarded systemd manager directive reviews with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "a66c96ae-5135-4d61-8809-9097d4503881"
QUERY_NAME = "RHEL 9 Guarded systemd Ctrl-Alt-Delete Configuration Review"
TEXT_SUFFIX = (
    "The source fix specifies [Manager] CtrlAltDelBurstAction=none. This review "
    "does not resolve sections, drop-in precedence, effective "
    "systemd configuration, daemon reload, task execution, host identity or "
    "compliance."
)
INI_SUFFIX = (
    "The source fix specifies [Manager] CtrlAltDelBurstAction=none. This review "
    "does not resolve drop-in precedence, effective systemd "
    "configuration, daemon reload, task execution, host identity or compliance."
)
EXPECTED = [
    (
        "positive.yaml",
        6,
        "V-257784 RHEL-09-211045 systemd manager directive review",
        "path=/etc/systemd/system.conf.d/55-CtrlAltDel-BurstAction.conf; "
        "declared setting=literal line=CtrlAltDelBurstAction=none; "
        "task loop=not declared",
        TEXT_SUFFIX,
    ),
    (
        "positive.yaml",
        14,
        "V-257784 RHEL-09-211045 systemd manager directive review",
        "path=/etc/systemd/system.conf; declared setting=literal content "
        "identifies CtrlAltDelBurstAction; section/value require review; "
        "task loop=not declared",
        TEXT_SUFFIX,
    ),
    (
        "positive.yaml",
        24,
        "V-257784 RHEL-09-211045 systemd manager directive review",
        "path=/etc/systemd/system.conf.d/55-CtrlAltDel-BurstAction.conf; "
        "option=CtrlAltDelBurstAction; section=declared Manager; "
        "value=declared none; state=not declared; documented "
        "default=present; not inferred; task loop=not declared",
        INI_SUFFIX,
    ),
    (
        "positive.yaml",
        34,
        "V-257784 RHEL-09-211045 systemd manager directive review",
        "path=/etc/systemd/system.conf.d/99-local.conf; declared setting="
        "literal block identifies CtrlAltDelBurstAction; "
        "section/value require review; task loop=not declared",
        TEXT_SUFFIX,
    ),
    (
        "positive.yaml",
        44,
        "V-257784 RHEL-09-211045 systemd manager directive review",
        "path=/etc/systemd/system.conf.d/50-template.conf; declared setting="
        "rendered template content unknown; task loop=not declared",
        TEXT_SUFFIX,
    ),
    (
        "positive.yaml",
        52,
        "V-257784 RHEL-09-211045 systemd manager directive review",
        "path=/etc/systemd/system.conf.d/60-assembled.conf; declared setting="
        "source fragments and assembled content unknown; task loop=not declared",
        TEXT_SUFFIX,
    ),
    (
        "positive.yaml",
        60,
        "V-257784 RHEL-09-211045 systemd manager directive review",
        "path=/etc/systemd/system.conf.d/70-downloaded.conf; declared setting="
        "downloaded content unknown; task loop=not declared",
        TEXT_SUFFIX,
    ),
    (
        "positive.yaml",
        68,
        "V-257784 RHEL-09-211045 systemd manager directive review",
        "path=/etc/systemd/system.conf; declared setting=literal "
        "regexp=^CtrlAltDelBurstAction=.*$; replacement=declared "
        "CtrlAltDelBurstAction=none; task loop=not declared",
        TEXT_SUFFIX,
    ),
    (
        "unknown.yaml",
        6,
        "V-257784 RHEL-09-211045 systemd manager directive review",
        "path=/etc/systemd/system.conf; declared setting=unknown; "
        "task loop=not declared",
        TEXT_SUFFIX,
    ),
    (
        "unknown.yaml",
        14,
        "V-257784 RHEL-09-211045 systemd manager directive review",
        "path=/etc/systemd/system.conf.d/55-CtrlAltDel-BurstAction.conf; "
        "declared setting=source file content unknown; task loop=not declared",
        TEXT_SUFFIX,
    ),
    (
        "unknown.yaml",
        22,
        "V-257784 RHEL-09-211045 systemd manager directive review",
        "path=/etc/systemd/system.conf; option=CtrlAltDelBurstAction; "
        "section=declared Manager; value=unknown; state=not declared; "
        "documented default=present; not inferred; task loop=not declared",
        INI_SUFFIX,
    ),
    (
        "unknown.yaml",
        32,
        "V-257784 RHEL-09-211045 systemd manager directive review",
        "path=/etc/systemd/system.conf; option=CtrlAltDelBurstAction; "
        "section=declared Manager; value=unknown; values list is not expanded; "
        "state=not declared; documented default=present; not inferred; "
        "task loop=not declared",
        INI_SUFFIX,
    ),
    (
        "unknown.yaml",
        77,
        "V-257784 RHEL-09-211045 systemd manager directive review",
        "path=/etc/systemd/system.conf; declared setting=literal "
        "regexp=^CtrlAltDelBurstAction=.*$; replacement=unknown; "
        "task loop=not declared",
        TEXT_SUFFIX,
    ),
]


def scan():
    query = ROOT / "queries" / "ansible" / "redhat" / (
        "rhel9_systemd_ctrl_alt_del_declaration_review"
    )
    with tempfile.TemporaryDirectory(prefix="kics-rhel9-systemd-cad-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p",
            "/queries/ansible/redhat/"
            "rhel9_systemd_ctrl_alt_del_declaration_review/test",
            "-q",
            "/queries/ansible/redhat/"
            "rhel9_systemd_ctrl_alt_del_declaration_review",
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
        if report["queries_failed_to_execute"] or report["files_failed_to_scan"]:
            raise RuntimeError(
                f"KICS parse or query failure:\n{completed.stdout}\n"
                f"{completed.stderr}\nReport: {report}"
            )

    assert report["kics_version"] == "v2.2.3", report["kics_version"]
    assert report["queries_total"] == 1, report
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
            finding["search_key"],
            finding["actual_value"],
        )
        for finding in result["files"]
    ]
    expected = [
        (name, line, key, f"{value}. {suffix}")
        for name, line, key, value, suffix in EXPECTED
    ]
    assert sorted(actual) == sorted(expected), actual
    positive = json.loads(
        (query / "test" / "positive_expected_result.json").read_text()
    )
    assert positive == [
        {
            "queryName": QUERY_NAME,
            "severity": "INFO",
            "line": line,
            "fileName": filename,
        }
        for filename, line, _, _, _ in EXPECTED
        if filename == "positive.yaml"
    ]
    print(
        f"Ansible: files={report['files_parsed']} findings={report['total_counter']} "
        f"query={result['query_id']}"
    )


if __name__ == "__main__":
    scan()
