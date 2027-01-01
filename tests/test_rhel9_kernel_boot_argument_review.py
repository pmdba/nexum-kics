#!/usr/bin/env python3
"""Verify RHEL 9 guarded GRUB and bootloader role review results with KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "b18cff52-4740-4993-bfd1-914d0f6dc44e"
QUERY_NAME = "RHEL 9 Guarded Kernel Boot Argument Declaration Review"
KERNEL_CASES = [
    ("V-257792", "RHEL-09-212035", "vsyscall", "none"),
    ("V-257793", "RHEL-09-212040", "page_poison", "1"),
    ("V-257794", "RHEL-09-212045", "init_on_free", "1"),
    ("V-257795", "RHEL-09-212050", "pti", "on"),
    ("V-257796", "RHEL-09-212055", "audit", "1"),
]
CONTROL_BY_ID = {
    control_id: (rule_version, parameter, value)
    for control_id, rule_version, parameter, value in KERNEL_CASES
}
FILE_SUFFIX = (
    "Literal fragments do not establish the complete GRUB configuration, "
    "effective boot arguments, task execution, host identity or compliance."
)
ROLE_SUFFIX = (
    "Role input is a declaration only; it does not establish persistent GRUB "
    "defaults, effective boot arguments, task execution, host identity or "
    "compliance."
)
EXTERNAL_TEXT = "unknown external, rendered, assembled or downloaded content"
UNKNOWN_FILE_TEXT = (
    "unknown (null, non-string or templated content); effective value is not evaluated"
)
EXPECTED = []
EXPECTED_RESOURCE_TYPES = {}


def search_key(control_id):
    rule_version, parameter, _ = CONTROL_BY_ID[control_id]
    return (
        f"{control_id} {rule_version} {parameter} "
        "boot argument declaration review"
    )


def add_expected(filename, line, control_id, value, resource_type):
    key = search_key(control_id)
    EXPECTED.append((filename, line, key, value))
    EXPECTED_RESOURCE_TYPES[(filename, line, key)] = resource_type


def file_result(control_id, status, module):
    module_state = (
        "not declared; documented default=present; not inferred"
        if module in {
            "lineinfile",
            "ansible.builtin.lineinfile",
            "blockinfile",
            "ansible.builtin.blockinfile",
        }
        else "not applicable"
    )
    return (
        f"path=/etc/default/grub; module state={module_state}; "
        f"declared text={status}; "
        "task loop=not declared"
    )


def role_result(
    role,
    kernel,
    control_id,
    value,
    state="not declared; documented default=present; not inferred",
    loop="not declared",
):
    _, parameter, _ = CONTROL_BY_ID[control_id]
    if control_id == "V-257795" and value in ("on", "declared literal on"):
        value = (
            "unknown (KICS does not preserve YAML scalar quoting; role input "
            "requires pti value on as a quoted string)"
        )
    return (
        f"role={role}; bootloader_settings kernel={kernel}; "
        f"option=declared {parameter}; value={value}; state={state}; "
        f"task loop={loop}"
    )


def add_file_group(filename, line, module, statuses):
    for control_id, status in statuses.items():
        add_expected(
            filename, line, control_id, file_result(control_id, status, module), module
        )


ALL_CONTROLS = [case[0] for case in KERNEL_CASES]
EXPECTED_GRUB_VARIABLE = {
    control_id: (
        "literal text contains "
        f'{CONTROL_BY_ID[control_id][1]}={CONTROL_BY_ID[control_id][2]}; '
        "comments and shell/GRUB parsing are not evaluated"
    )
    for control_id in ALL_CONTROLS
}
EXPECTED_BLOCK = {
    control_id: (
        "literal text contains page_poison=1; comments and shell/GRUB parsing "
        "are not evaluated"
        if control_id == "V-257793"
        else "literal GRUB_CMDLINE_LINUX text is present; "
        f"{CONTROL_BY_ID[control_id][1]} was not observed in this fragment"
    )
    for control_id in ALL_CONTROLS
}
EXPECTED_REPLACE = {
    control_id: (
        "literal text contains init_on_free=1; comments and shell/GRUB parsing "
        "are not evaluated"
        if control_id == "V-257794"
        else "literal GRUB_CMDLINE_LINUX text is present; "
        f"{CONTROL_BY_ID[control_id][1]} was not observed in this fragment"
    )
    for control_id in ALL_CONTROLS
}

for control_id in ALL_CONTROLS:
    _, parameter, value = CONTROL_BY_ID[control_id]
    add_expected(
        "positive.yaml",
        3,
        control_id,
        role_result(
            "redhat.rhel_system_roles.bootloader",
            "declared ALL",
            control_id,
            f"declared literal {value}",
            state=(
                "declared present"
                if control_id == "V-257793"
                else "declared absent"
                if control_id == "V-257795"
                else "not declared; documented default=present; not inferred"
            ),
            loop="declared; not expanded",
        ),
        "ansible.builtin.include_role",
    )
add_file_group("positive.yaml", 27, "ansible.builtin.lineinfile", EXPECTED_GRUB_VARIABLE)
add_file_group("positive.yaml", 33, "blockinfile", EXPECTED_BLOCK)
add_file_group("positive.yaml", 41, "replace", EXPECTED_REPLACE)
for line, module in (
    (50, "copy"),
    (58, "template"),
    (66, "assemble"),
    (74, "get_url"),
):
    add_file_group(
        "positive.yaml",
        line,
        module,
        {control_id: EXTERNAL_TEXT for control_id in ALL_CONTROLS},
    )
add_expected(
    "positive.yaml",
    82,
    "V-257796",
    role_result(
        "linux-system-roles.bootloader",
        "declared specific selector /boot/vmlinuz-rhel9",
        "V-257796",
        "declared literal 1",
    ),
    "import_role",
)

for control_id in ALL_CONTROLS:
    _, parameter, _ = CONTROL_BY_ID[control_id]
    add_expected(
        "unknown.yaml",
        3,
        control_id,
        (
            f"role=redhat.rhel_system_roles.bootloader; "
            "bootloader_settings kernel=unknown bootloader_settings kernel selector; "
            "option=unknown (dynamic or unselected option name); "
            "value=unknown bootloader_settings value; "
            "state=unknown bootloader_settings state; task loop=not declared"
        ),
        "ansible.builtin.include_role",
    )
for control_id, value_status in (
    ("V-257792", "unknown (null, non-string or templated value)"),
    (
        "V-257795",
        "unknown (KICS does not preserve YAML scalar quoting; role input "
        "requires pti value on as a quoted string)",
    ),
):
    parameter = CONTROL_BY_ID[control_id][1]
    add_expected(
        "unknown.yaml",
        12,
        control_id,
        role_result(
            "redhat.rhel_system_roles.bootloader",
            "declared DEFAULT",
            control_id,
            value_status,
        ),
        "ansible.builtin.include_role",
    )
add_file_group(
    "unknown.yaml",
    27,
    "copy",
    {control_id: UNKNOWN_FILE_TEXT for control_id in ALL_CONTROLS},
)


def scan():
    query = ROOT / "queries" / "ansible" / "redhat" / (
        "rhel9_kernel_boot_argument_review"
    )
    with tempfile.TemporaryDirectory(prefix="kics-rhel9-kernel-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p",
            "/queries/ansible/redhat/"
            "rhel9_kernel_boot_argument_review/test",
            "-q",
            "/queries/ansible/redhat/rhel9_kernel_boot_argument_review",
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
        (
            filename,
            line,
            key,
            f"{value}. {ROLE_SUFFIX if value.startswith('role=') else FILE_SUFFIX}",
        )
        for filename, line, key, value in EXPECTED
    ]
    actual_set = set(actual)
    expected_set = set(expected)
    assert actual_set == expected_set, {
        "missing": sorted(expected_set - actual_set),
        "unexpected": sorted(actual_set - expected_set),
    }
    for finding in result["files"]:
        identity = (
            Path(finding["file_name"]).name,
            finding["line"],
            finding["search_key"],
        )
        assert finding["search_line"] == finding["line"], finding
        assert finding["resource_type"] == EXPECTED_RESOURCE_TYPES[identity], finding

    for fixture_name in ("positive", "unknown"):
        expected_json = json.loads(
            (query / "test" / f"{fixture_name}_expected_result.json").read_text()
        )
        fixture_expected = [
            (filename, line)
            for filename, line, _, _ in EXPECTED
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
