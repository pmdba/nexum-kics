#!/usr/bin/env python3
"""Verify RHEL 9 guarded sysctl declaration fixtures with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "5b9d1821-cf2d-47ec-9202-5f696433679a"
QUERY_NAME = "RHEL 9 Guarded Sysctl Declaration Review"
SUFFIX = (
    "The task has a literal RHEL 9 when guard; it does not establish host "
    "identity, task execution, effective kernel state, router applicability, "
    "reload or compliance."
)
SYSCTL_CASES = [
    ("kernel.dmesg_restrict", "V-257797", "RHEL-09-213010", "1"),
    ("kernel.perf_event_paranoid", "V-257798", "RHEL-09-213015", "2"),
    ("kernel.kexec_load_disabled", "V-257799", "RHEL-09-213020", "1"),
    ("kernel.kptr_restrict", "V-257800", "RHEL-09-213025", "1"),
    ("fs.protected_hardlinks", "V-257801", "RHEL-09-213030", "1"),
    ("fs.protected_symlinks", "V-257802", "RHEL-09-213035", "1"),
    ("kernel.core_pattern", "V-257803", "RHEL-09-213040", "|/bin/false"),
    ("kernel.randomize_va_space", "V-257809", "RHEL-09-213070", "2"),
    ("kernel.unprivileged_bpf_disabled", "V-257810", "RHEL-09-213075", "1"),
    ("kernel.yama.ptrace_scope", "V-257811", "RHEL-09-213080", "1"),
    ("user.max_user_namespaces", "V-257816", "RHEL-09-213105", "0"),
    ("net.core.bpf_jit_harden", "V-257942", "RHEL-09-251045", "2"),
    ("net.ipv4.tcp_syncookies", "V-257957", "RHEL-09-253010", "1"),
    ("net.ipv4.conf.all.accept_redirects", "V-257958", "RHEL-09-253015", "0"),
    ("net.ipv4.conf.all.accept_source_route", "V-257959", "RHEL-09-253020", "0"),
    ("net.ipv4.conf.all.log_martians", "V-257960", "RHEL-09-253025", "1"),
    ("net.ipv4.conf.default.log_martians", "V-257961", "RHEL-09-253030", "1"),
    ("net.ipv4.conf.all.rp_filter", "V-257962", "RHEL-09-253035", "1"),
    ("net.ipv4.conf.default.accept_redirects", "V-257963", "RHEL-09-253040", "0"),
    ("net.ipv4.conf.default.accept_source_route", "V-257964", "RHEL-09-253045", "0"),
    ("net.ipv4.conf.default.rp_filter", "V-257965", "RHEL-09-253050", "1"),
    ("net.ipv4.icmp_echo_ignore_broadcasts", "V-257966", "RHEL-09-253055", "1"),
    ("net.ipv4.icmp_ignore_bogus_error_responses", "V-257967", "RHEL-09-253060", "1"),
    ("net.ipv4.conf.all.send_redirects", "V-257968", "RHEL-09-253065", "0"),
    ("net.ipv4.conf.default.send_redirects", "V-257969", "RHEL-09-253070", "0"),
    ("net.ipv4.conf.all.forwarding", "V-257970", "RHEL-09-253075", "0"),
    ("net.ipv6.conf.all.accept_ra", "V-257971", "RHEL-09-254010", "0"),
    ("net.ipv6.conf.all.accept_redirects", "V-257972", "RHEL-09-254015", "0"),
    ("net.ipv6.conf.all.accept_source_route", "V-257973", "RHEL-09-254020", "0"),
    ("net.ipv6.conf.all.forwarding", "V-257974", "RHEL-09-254025", "0"),
    ("net.ipv6.conf.default.accept_ra", "V-257975", "RHEL-09-254030", "0"),
    ("net.ipv6.conf.default.accept_redirects", "V-257976", "RHEL-09-254035", "0"),
    ("net.ipv6.conf.default.accept_source_route", "V-257977", "RHEL-09-254040", "0"),
]
EXPECTED = [
    (
        "positive.yaml",
        6 if index == 0 else 17 + 9 * (index - 1),
        f"{control} {version} sysctl declaration review",
        f"parameter={parameter}; source-declared expected value={value}; "
        f"declared value=declared {value}; state=declared present; "
        f"sysctl_file={'declared /etc/sysctl.d/99-rhel9-review.conf' if index == 0 else 'not declared; documented default /etc/sysctl.conf'}; "
        "sysctl_set=not declared; documented default false; not inferred; "
        f"reload={'declared false' if index == 0 else 'not declared; documented default true; not inferred'}; "
        "task loop=not declared",
    )
    for index, (parameter, control, version, value) in enumerate(SYSCTL_CASES)
] + [
    (
        "unknown.yaml",
        6,
        "V-257797 RHEL-09-213010 sysctl declaration review",
        "parameter=kernel.dmesg_restrict; source-declared expected value=1; "
        "declared value=not declared; state=not declared; documented default present; not inferred; "
        "sysctl_file=not declared; documented default /etc/sysctl.conf; "
        "sysctl_set=not declared; documented default false; not inferred; "
        "reload=not declared; documented default true; not inferred; task loop=not declared",
    ),
    (
        "unknown.yaml",
        13,
        "V-257798 RHEL-09-213015 sysctl declaration review",
        "parameter=kernel.perf_event_paranoid; source-declared expected value=2; "
        "declared value=unknown; state=declared present; "
        "sysctl_file=not declared; documented default /etc/sysctl.conf; "
        "sysctl_set=not declared; documented default false; not inferred; "
        "reload=not declared; documented default true; not inferred; task loop=not declared",
    ),
    (
        "unknown.yaml",
        22,
        "V-257799 RHEL-09-213020 sysctl declaration review",
        "parameter=kernel.kexec_load_disabled; source-declared expected value=1; "
        "declared value=unknown; state=declared present; "
        "sysctl_file=not declared; documented default /etc/sysctl.conf; "
        "sysctl_set=not declared; documented default false; not inferred; "
        "reload=not declared; documented default true; not inferred; task loop=not declared",
    ),
    (
        "unknown.yaml",
        31,
        "V-257800 RHEL-09-213025 sysctl declaration review",
        "parameter=kernel.kptr_restrict; source-declared expected value=1; "
        "declared value=declared 1; state=unknown; sysctl_file=unknown; "
        "sysctl_set=unknown; reload=unknown; task loop=declared; not expanded",
    ),
    (
        "unknown.yaml",
        73,
        "V-257970 RHEL-09-253075 sysctl declaration review",
        "parameter=net.ipv4.conf.all.forwarding; source-declared expected value=0; "
        "declared value=declared 1; state=declared present; "
        "sysctl_file=not declared; documented default /etc/sysctl.conf; "
        "sysctl_set=declared true; "
        "reload=not declared; documented default true; not inferred; task loop=not declared",
    ),
]


def scan():
    query = ROOT / "queries" / "ansible" / "redhat" / (
        "rhel9_sysctl_declaration_review"
    )
    with tempfile.TemporaryDirectory(prefix="kics-rhel9-sysctl-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/queries/ansible/redhat/rhel9_sysctl_declaration_review/test",
            "-q", "/queries/ansible/redhat/rhel9_sysctl_declaration_review",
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
            finding["search_key"],
            finding["actual_value"],
        )
        for finding in result["files"]
    ]
    expected = [
        (name, line, key, f"{value}. {SUFFIX}")
        for name, line, key, value in EXPECTED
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
        for filename, line, _, _ in EXPECTED
        if filename == "positive.yaml"
    ]
    print(
        f"Ansible: files={report['files_parsed']} findings={report['total_counter']} "
        f"query={result['query_id']}"
    )


if __name__ == "__main__":
    scan()
