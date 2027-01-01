#!/usr/bin/env python3
"""Verify RHEL 9 guarded mount declaration reviews with pinned KICS."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
QUERY_ID = "008a69bb-6547-4300-a40c-b09c0b454296"
DESCRIPTION_ID = "4a0ed751"
QUERY_NAME = "RHEL 9 Guarded Mount Declaration Review"
SUFFIX = (
    "The task has a literal RHEL 9 when guard; it does not establish host "
    "identity, task execution, effective mounts or options, filesystem "
    "separation, applicability or compliance."
)
MOUNT_CASES = [
    ("/tmp", "V-257844", "RHEL-09-231015", ""),
    ("/var", "V-257845", "RHEL-09-231020", ""),
    ("/var/log", "V-257846", "RHEL-09-231025", ""),
    ("/var/tmp", "V-257848", "RHEL-09-231035", ""),
    ("/home", "V-257850", "RHEL-09-231045", "nodev"),
    ("/home", "V-257851", "RHEL-09-231050", "nosuid"),
    ("/home", "V-257852", "RHEL-09-231055", "noexec"),
    ("NFS", "V-257854", "RHEL-09-231065", "nodev"),
    ("NFS", "V-257855", "RHEL-09-231070", "noexec"),
    ("NFS", "V-257856", "RHEL-09-231075", "nosuid"),
    ("/boot", "V-257860", "RHEL-09-231095", "nodev"),
    ("/boot", "V-257861", "RHEL-09-231100", "nosuid"),
    ("/boot/efi", "V-257862", "RHEL-09-231105", "nosuid"),
    ("/dev/shm", "V-257863", "RHEL-09-231110", "nodev"),
    ("/dev/shm", "V-257864", "RHEL-09-231115", "noexec"),
    ("/dev/shm", "V-257865", "RHEL-09-231120", "nosuid"),
    ("/tmp", "V-257866", "RHEL-09-231125", "nodev"),
    ("/tmp", "V-257867", "RHEL-09-231130", "noexec"),
    ("/tmp", "V-257868", "RHEL-09-231135", "nosuid"),
    ("/var", "V-257869", "RHEL-09-231140", "nodev"),
    ("/var/log", "V-257870", "RHEL-09-231145", "nodev"),
    ("/var/log", "V-257871", "RHEL-09-231150", "noexec"),
    ("/var/log", "V-257872", "RHEL-09-231155", "nosuid"),
    ("/var/log/audit", "V-257873", "RHEL-09-231160", "nodev"),
    ("/var/log/audit", "V-257874", "RHEL-09-231165", "noexec"),
    ("/var/log/audit", "V-257875", "RHEL-09-231170", "nosuid"),
    ("/var/tmp", "V-257876", "RHEL-09-231175", "nodev"),
    ("/var/tmp", "V-257877", "RHEL-09-231180", "noexec"),
    ("/var/tmp", "V-257878", "RHEL-09-231185", "nosuid"),
]

# Each scenario specifies the observed status, not effective mount behavior.
SCENARIOS = [
    ("positive.yaml", 6, "/home", "declared mounted", "not declared", "not declared", "option declared"),
    ("positive.yaml", 13, "/boot", "declared present", "not declared", "not declared", "option declared"),
    ("positive.yaml", 20, "/boot/efi", "declared mounted", "not declared", "not declared", "option declared"),
    ("positive.yaml", 28, "/dev/shm", "declared ephemeral", "ignored for ephemeral state", "not declared", "option declared"),
    ("positive.yaml", 35, "/tmp", "declared mounted", "not declared", "not declared", "option declared"),
    ("positive.yaml", 42, "/var", "declared present", "not declared", "not declared", "option declared"),
    ("positive.yaml", 49, "/var/log", "declared mounted", "not declared", "not declared", "option declared"),
    ("positive.yaml", 56, "/var/log/audit", "declared mounted", "not declared", "not declared", "option declared"),
    ("positive.yaml", 63, "/var/tmp", "declared mounted", "not declared", "not declared", "option declared"),
    ("positive.yaml", 70, "NFS", "declared present", "not declared", "not declared", "option declared"),
    ("unknown.yaml", 6, "/boot", "declared mounted", "not declared", "not declared", "unknown"),
    ("unknown.yaml", 12, "/tmp", "unknown", "not declared", "not declared", "unknown"),
    ("unknown.yaml", 19, "/var/log", "declared remounted", "not declared", "declared; not expanded", "both option and opposite declared"),
    ("unknown.yaml", 31, "/var/tmp", "declared present", "declared alternate file", "not declared", "unknown"),
    ("unknown.yaml", 39, "/home", "declared unmounted", "not declared", "not declared", "not applicable to declared removal or unmount"),
    ("unknown.yaml", 46, "/boot/efi", "declared absent_from_fstab", "not declared", "not declared", "not applicable to declared removal or unmount"),
    ("unknown.yaml", 52, "NFS", "unknown", "not declared", "not declared", {
        "nodev": "option not declared", "noexec": "option declared", "nosuid": "option not declared",
    }),
    ("unknown.yaml", 86, "/dev/shm", "declared absent", "not declared", "not declared", "not applicable to declared removal or unmount"),
    ("unknown.yaml", 93, "/var", "unknown", "unknown", "not declared", "unknown"),
    ("unknown.yaml", 100, "/boot", "declared mounted", "not declared", "not declared", "opposite declared"),
]


def expected_findings():
    results = []
    for filename, line, target, state, fstab, loop, status in SCENARIOS:
        for path, control, version, option in MOUNT_CASES:
            if target != path:
                continue
            actual_status = (
                "not evaluated for filesystem declaration" if not option
                else status[option] if isinstance(status, dict)
                else status
            )
            value = (
                f"target={target}; required option={option or 'not applicable'}; "
                f"option declaration={actual_status}; state={state}; "
                f"fstab={fstab}; task loop={loop}"
            )
            results.append((filename, line, f"{control} {version} mount declaration review", value))
    return results


EXPECTED = expected_findings()


def verify_metadata():
    query = ROOT / "queries" / "ansible" / "redhat" / "rhel9_mount_declaration_review"
    metadata = json.loads((query / "metadata.json").read_text())
    assert metadata["id"] == QUERY_ID
    assert metadata["descriptionID"] == DESCRIPTION_ID
    for path in (ROOT / "queries").rglob("metadata.json"):
        if path == query / "metadata.json":
            continue
        other = json.loads(path.read_text(encoding="utf-8-sig"))
        assert QUERY_ID not in (other.get("id"), other.get("descriptionID")), path
        assert DESCRIPTION_ID not in (other.get("id"), other.get("descriptionID")), path
    command = [
        "docker", "run", "--rm", "--network", "none", "--entrypoint", "/bin/sh",
        IMAGE, "-c", f"grep -R -l -E '{QUERY_ID}|{DESCRIPTION_ID}' /app/bin/assets/queries",
    ]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 1:
        raise RuntimeError(f"Bundled ID collision or grep failure: {result.stdout} {result.stderr}")


def scan():
    query = ROOT / "queries" / "ansible" / "redhat" / "rhel9_mount_declaration_review"
    verify_metadata()
    with tempfile.TemporaryDirectory(prefix="kics-rhel9-mounts-") as temp:
        output = Path(temp)
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro", "-v", f"{output}:/output",
            IMAGE, "scan", "-p", "/queries/ansible/redhat/rhel9_mount_declaration_review/test",
            "-q", "/queries/ansible/redhat/rhel9_mount_declaration_review", "-t", "Ansible",
            "-o", "/output", "--report-formats", "json", "--disable-secrets",
            "--ignore-on-exit", "results", "--no-progress", "--ci",
        ]
        completed = subprocess.run(command, capture_output=True, text=True)
        report_path = output / "results.json"
        if completed.returncode or not report_path.is_file():
            raise RuntimeError(
                f"KICS failed or did not produce a report (exit {completed.returncode}):\n"
                f"{completed.stdout}\n{completed.stderr}"
            )
        report = json.loads(report_path.read_text())
    assert report["kics_version"] == "v2.2.3"
    assert report["queries_total"] == 1
    assert report["queries_failed_to_execute"] == report["files_failed_to_scan"] == 0
    assert report["files_parsed"] == 2
    assert report["total_counter"] == len(EXPECTED)
    result = report["queries"][0]
    assert (result["query_id"], result["query_name"], result["severity"]) == (QUERY_ID, QUERY_NAME, "INFO")
    actual = [
        (Path(f["file_name"]).name, f["line"], f["search_key"], f["actual_value"])
        for f in result["files"]
    ]
    expected = [(name, line, key, f"{value}. {SUFFIX}") for name, line, key, value in EXPECTED]
    assert sorted(actual) == sorted(expected), actual
    for finding in result["files"]:
        assert finding["search_line"] == finding["line"]
        assert finding["expected_value"] == (
            "Review the RHEL 9 mount declaration for " + finding["search_key"].split()[0]
        )
        assert "not-a-secret" not in json.dumps(finding)
    positive = json.loads((query / "test" / "positive_expected_result.json").read_text())
    assert sorted((item["line"], item["queryName"], item["severity"], item["fileName"]) for item in positive) == sorted(
        (line, QUERY_NAME, "INFO", name) for name, line, _, _ in EXPECTED if name == "positive.yaml"
    )
    print(f"Ansible: files={report['files_parsed']} findings={report['total_counter']} query={QUERY_ID}")


if __name__ == "__main__":
    scan()
