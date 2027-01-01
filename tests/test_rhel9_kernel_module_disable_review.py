#!/usr/bin/env python3
"""Verify RHEL 9 kernel-module declaration fixtures with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "1927b266-266e-47f5-9dd4-34be9659c1af"
QUERY_NAME = "RHEL 9 Guarded Kernel Module Disable Declaration Review"
CONTROL = {
    "atm": ("V-257804", "RHEL-09-213045"),
    "can": ("V-257805", "RHEL-09-213050"),
    "firewire-core": ("V-257806", "RHEL-09-213055"),
    "sctp": ("V-257807", "RHEL-09-213060"),
    "tipc": ("V-257808", "RHEL-09-213065"),
}
FILE_SUFFIX = (
    "Literal declarations and role options are review signals only; comments, "
    "precedence, ISSO exceptions, task execution, loaded-module state and "
    "compliance are not evaluated."
)
BLACKLIST_SUFFIX = (
    "A blacklist does not prevent direct module-name loading; task execution, "
    "ISSO exceptions and compliance are not evaluated."
)
EXPECTED = [
    (
        "positive.yaml",
        2,
        "ansible.builtin.lineinfile",
        "Review ATM install override declaration",
        "atm",
        "target=/etc/modprobe.d/atm.conf; file state=not declared; "
        "documented default=present; not inferred; literal fragment install "
        "atm /bin/false=true; blacklist atm=false; comments, syntax, ordering "
        "and other files are not evaluated; task loop=not declared",
        FILE_SUFFIX,
    ),
    (
        "positive.yaml",
        10,
        "ansible.builtin.lineinfile",
        "Review an ATM removal-state declaration",
        "atm",
        "target=/etc/modprobe.d/atm.conf; file state=declared absent; literal "
        "fragment install atm /bin/false=false; blacklist atm=true; comments, "
        "syntax, ordering and other files are not evaluated; task loop=not declared",
        FILE_SUFFIX,
    ),
    (
        "positive.yaml",
        19,
        "ansible.builtin.copy",
        "Review CAN directives in a shared config file",
        "can",
        "target=/etc/modprobe.d/custom.conf; file state=not applicable; "
        "literal fragment install can /bin/false=true; blacklist can=true; "
        "comments, syntax, ordering and other files are not evaluated; "
        "task loop=not declared",
        FILE_SUFFIX,
    ),
    (
        "positive.yaml",
        29,
        "ansible.builtin.blockinfile",
        "Review FireWire blacklist declaration",
        "firewire-core",
        "target=/etc/modprobe.conf; file state=not declared; documented "
        "default=present; not inferred; literal fragment install "
        "firewire-core /bin/false=false; blacklist firewire-core=true; "
        "comments, syntax, ordering and other files are not evaluated; "
        "task loop=not declared",
        FILE_SUFFIX,
    ),
    (
        "positive.yaml",
        37,
        "replace",
        "Review SCTP replacement fragment",
        "sctp",
        "target=/etc/modprobe.d/custom.conf; file state=not applicable; "
        "literal fragment install sctp /bin/false=false; blacklist sctp=true; "
        "comments, syntax, ordering and other files are not evaluated; "
        "resulting file content remains unknown; task loop=not declared",
        FILE_SUFFIX,
    ),
    (
        "positive.yaml",
        46,
        "community.general.kernel_blacklist",
        "Review the community blacklist module",
        "tipc",
        "community.general.kernel_blacklist state=declared present; "
        "blacklist_file=not declared; documented default="
        "/etc/modprobe.d/blacklist-ansible.conf; not inferred; blacklist-only "
        "declaration does not express install tipc /bin/false; task loop=not declared",
        BLACKLIST_SUFFIX,
    ),
    (
        "positive.yaml",
        54,
        "community.general.modprobe",
        "Review community modprobe persistent removal intent",
        "sctp",
        "community.general.modprobe state=declared absent; persistent=declared "
        "absent; params=not declared; documented default empty string; not "
        "inferred; persistent removal only comments load/options declarations "
        "and does not express install sctp /bin/false or blacklist sctp; "
        "loaded-module state, task execution and compliance are not evaluated; "
        "task loop=declared; not expanded.",
        "",
    ),
    (
        "unknown.yaml",
        2,
        "ansible.builtin.template",
        "ATM template output is unknown at the source-specific path",
        "atm",
        "target=/etc/modprobe.d/atm.conf; file state=not applicable; "
        "unknown rendered template content; module token is known from the "
        "official target path; task loop=not declared",
        FILE_SUFFIX,
    ),
    (
        "unknown.yaml",
        10,
        "ansible.builtin.copy",
        "CAN copy source content is unknown at the source-specific path",
        "can",
        "target=/etc/modprobe.d/can.conf; file state=not applicable; "
        "unknown external copy source content; module token is known from the "
        "official target path; task loop=not declared",
        FILE_SUFFIX,
    ),
    (
        "unknown.yaml",
        18,
        "ansible.builtin.lineinfile",
        "FireWire line contains a dynamic command",
        "firewire-core",
        "target=/etc/modprobe.d/custom.conf; file state=not declared; "
        "documented default=present; not inferred; unknown (templated fragment "
        "mentions module; resulting directive is not evaluated); task loop=not declared",
        FILE_SUFFIX,
    ),
    (
        "unknown.yaml",
        26,
        "community.general.kernel_blacklist",
        "SCTP blacklist state and path are dynamic",
        "sctp",
        "community.general.kernel_blacklist state=unknown (null, non-string "
        "or templated state); blacklist_file=unknown (null, non-string or "
        "templated path); blacklist-only declaration does not express install "
        "sctp /bin/false; task loop=not declared",
        BLACKLIST_SUFFIX,
    ),
    (
        "unknown.yaml",
        35,
        "community.general.modprobe",
        "TIPC persistent module options are null",
        "tipc",
        "community.general.modprobe state=declared absent; persistent=unknown "
        "(null, non-string or templated value); params=not declared; "
        "documented default empty string; not inferred; persistent removal "
        "only comments load/options declarations and does not express install "
        "tipc /bin/false or blacklist tipc; loaded-module state, task execution "
        "and compliance are not evaluated; task loop=not declared.",
        "",
    ),
]


def scan():
    query = ROOT / "queries" / "ansible" / "redhat" / (
        "rhel9_kernel_module_disable_review"
    )
    with tempfile.TemporaryDirectory(prefix="kics-rhel9-kernel-modules-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/queries/ansible/redhat/rhel9_kernel_module_disable_review/test",
            "-q", "/queries/ansible/redhat/rhel9_kernel_module_disable_review",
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
            finding["issue_type"],
        )
        for finding in result["files"]
    ]
    expected = []
    for filename, line, resource_type, resource_name, module_name, value, suffix in EXPECTED:
        control_id, version = CONTROL[module_name]
        actual_value = f"module={module_name}; {value}"
        if suffix:
            actual_value += f". {suffix}"
        expected.append(
            (
                filename,
                line,
                line,
                resource_type,
                resource_name,
                f"{control_id} {version} kernel module configuration review",
                f"Review the declared modprobe configuration for {control_id}",
                actual_value,
                "IncorrectValue",
            )
        )
    assert sorted(actual) == sorted(expected), actual
    for fixture_name in ("positive", "unknown"):
        expected_json = json.loads(
            (query / "test" / f"{fixture_name}_expected_result.json").read_text()
        )
        fixture_expected = [
            (filename, line)
            for filename, line, *_ in EXPECTED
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
