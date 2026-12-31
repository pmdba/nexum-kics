#!/usr/bin/env python3
"""Validate the RHEL 9 V2R10 source inventory and mapping ledger."""

import argparse
import csv
import hashlib
import html
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NS = {"x": "http://checklists.nist.gov/xccdf/1.1"}
sys.path.insert(0, str(ROOT / "tests"))
from test_rhel9_package_declaration_review import PACKAGE_CASES, QUERY_ID as PACKAGE_QUERY_ID
from test_rhel9_sysctl_declaration_review import (
    QUERY_ID as SYSCTL_QUERY_ID,
    SYSCTL_CASES,
)
from test_rhel9_ssh_declaration_review import (
    QUERY_ID as SSH_QUERY_ID,
    SSH_CASES,
)
from test_rhel9_account_policy_declaration_review import (
    ACCOUNT_CASES,
    QUERY_ID as ACCOUNT_POLICY_QUERY_ID,
)
from test_rhel9_ssh_file_metadata_review import (
    FILE_CONTROL_CASES,
    QUERY_ID as SSH_FILE_METADATA_QUERY_ID,
)
from test_rhel9_systemd_ctrl_alt_del_declaration_review import (
    QUERY_ID as SYSTEMD_CAD_QUERY_ID,
)
from test_rhel9_login_banner_content_review import (
    QUERY_ID as LOGIN_BANNER_QUERY_ID,
)


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def normalized(element):
    return " ".join("".join(element.itertext()).split()) if element is not None else ""


def verify_archive(path, source, inventory):
    assert hashlib.sha256(path.read_bytes()).hexdigest() == source["source_archive_sha256"]
    with zipfile.ZipFile(path) as archive:
        names = [
            name for name in archive.namelist()
            if name.endswith("/" + source["source_xccdf_filename"])
        ]
        assert len(names) == 1, names
        data = archive.read(names[0])
    assert hashlib.sha256(data).hexdigest() == source["official_xccdf_sha256"]
    benchmark = ET.fromstring(data)
    rules = {
        "V-" + rule.get("id").split("-")[1].split("r")[0]: rule
        for rule in benchmark.findall(".//x:Rule", NS)
    }
    assert set(rules) == {row["control_id"] for row in inventory}
    for row in inventory:
        rule = rules[row["control_id"]]
        assert rule.get("id") == row["rule_id"]
        assert rule.get("severity") == row["severity"]
        assert normalized(rule.find("x:version", NS)) == row["rule_version"]
        assert normalized(rule.find("x:title", NS)) == row["full_requirement"]
        assert normalized(rule.find("x:check", NS)) == row["check_text"]
        assert normalized(rule.find("x:fixtext", NS)) == row["fix_text"]
        assert row["source_location"].endswith(
            f"Rule[@id='{row['rule_id']}']"
        )
        description = html.unescape(
            rule.findtext("x:description", default="", namespaces=NS)
        )
        match = re.search(r"<VulnDiscussion>(.*?)</VulnDiscussion>", description, re.S)
        discussion = " ".join(match.group(1).split()) if match else ""
        assert discussion == row["vulnerability_discussion"], row["control_id"]
    print(f"Official archive: {len(rules)} rule records and full source text match")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--official-archive", type=Path)
    args = parser.parse_args()
    manifest = json.loads((ROOT / "docs/source-manifest.json").read_text())
    source = manifest["rhel"]
    assert source["guide"] == "Red Hat Enterprise Linux 9 STIG"
    assert source["version"] == "V2R10"
    assert source["release_date"] == "Release: 10 Benchmark Date: 30 Sep 2026"
    assert source["xccdf_status_date"] == "2026-09-29"
    assert source["control_count"] == 445
    assert source["source_catalog_url"] == "https://www.cyber.mil/stigs/downloads"
    assert source["source_archive_url"] == (
        "https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/"
        "U_RHEL_9_V2R10_STIG.zip"
    )
    assert source["official_archive_retrieved_date"] == "2026-12-30"
    assert source["official_archive_status"].startswith("Retrieved from the official archive")

    inventory = read_csv(ROOT / "docs/rhel-9-stig-inventory.csv")
    mapping = read_csv(ROOT / "docs/rhel-9-stig-mapping.csv")
    aggregate = [
        row for row in read_csv(ROOT / "docs/control-inventory.csv")
        if row["guide"] == source["guide"]
    ]
    assert len(inventory) == len(mapping) == len(aggregate) == source["control_count"]
    assert len({row["control_id"] for row in inventory}) == source["control_count"]
    assert len({row["rule_id"] for row in inventory}) == source["control_count"]
    assert all(row["full_requirement"] == row["title"] for row in inventory)
    assert all(row["source_archive_url"] == source["source_archive_url"] for row in inventory)
    assert all(row["source_archive_sha256"] == source["source_archive_sha256"] for row in inventory)
    assert all(row["source_xccdf_sha256"] == source["official_xccdf_sha256"] for row in inventory)
    assert all(row["source_verification"].startswith("Verified against official archive") for row in inventory)
    assert all(row["check_text"] and row["fix_text"] and row["source_location"] for row in inventory)

    source_by_control = {row["control_id"]: row for row in inventory}
    mapping_by_control = {row["control_id"]: row for row in mapping}
    aggregate_by_control = {row["control_id"]: row for row in aggregate}
    assert set(source_by_control) == set(mapping_by_control) == set(aggregate_by_control)
    for control_id, row in source_by_control.items():
        mapped = mapping_by_control[control_id]
        general = aggregate_by_control[control_id]
        assert mapped["rule_id"] == row["rule_id"]
        assert mapped["rule_version"] == row["rule_version"]
        assert mapped["full_requirement"] == row["full_requirement"]
        assert general["rule_id"] == row["rule_id"]
        assert general["rule_version"] == row["rule_version"]
        assert general["title"] == row["title"]
        assert general["source_xccdf_mirror"] == ""
        assert general["enumeration_status"].startswith("Verified against official archive")

    expected_queries = {
        "V-257782", "V-257783", "V-257785", "V-257786", "V-257818", "V-257936",
        "V-257944", "V-258036", "V-258039",
    }
    query_id = "dc793bb3-8578-4c01-9d9a-94d921238cc0"
    for control_id in expected_queries:
        row = mapping_by_control[control_id]
        assert row["ansible_query_id"] == query_id
        assert row["ansible_assessment"].startswith("IMPLEMENTED INFO")
        assert row["ansible_collection_module_property"]
        assert row["ansible_schema_version_source"]
        assert row["ansible_expected_behavior"]
        assert row["ansible_documented_defaults"]
        assert row["ansible_missing_null_unknown_expression"]
        assert row["ansible_predicate_and_fixtures"]
    rngd_source = source_by_control["V-257782"]
    rngd_mapping = mapping_by_control["V-257782"]
    assert rngd_source["rule_id"] == "SV-257782r1268251_rule"
    assert rngd_source["rule_version"] == "RHEL-09-211035"
    assert "systemctl is-active rngd" in rngd_source["check_text"]
    assert "enable --now rngd" in rngd_source["fix_text"]
    assert "FIPS-mode applicability is not evaluated" in (
        rngd_mapping["ansible_assessment"]
    )
    package_controls = {case[1] for case in PACKAGE_CASES}
    for control_id in package_controls:
        row = mapping_by_control[control_id]
        assert row["ansible_query_id"] == PACKAGE_QUERY_ID
        assert row["ansible_assessment"].startswith("IMPLEMENTED INFO:")
        assert row["ansible_collection_module_property"]
        assert row["ansible_schema_version_source"]
        assert row["ansible_expected_behavior"]
        assert row["ansible_documented_defaults"]
        assert row["ansible_missing_null_unknown_expression"]
        assert row["ansible_predicate_and_fixtures"]
    sysctl_controls = {case[1] for case in SYSCTL_CASES}
    for control_id in sysctl_controls:
        row = mapping_by_control[control_id]
        assert row["ansible_query_id"] == SYSCTL_QUERY_ID
        assert row["ansible_assessment"].startswith("IMPLEMENTED INFO:")
        assert "ansible.posix.sysctl" in row["ansible_collection_module_property"]
        assert "2.2.2" in row["ansible_schema_version_source"]
        assert row["ansible_expected_behavior"]
        assert row["ansible_documented_defaults"]
        assert row["ansible_missing_null_unknown_expression"]
        assert row["ansible_predicate_and_fixtures"]
    for parameter, control_id, version, value in SYSCTL_CASES:
        source = source_by_control[control_id]
        assert source["rule_version"] == version
        assert re.search(
            rf"{re.escape(parameter)}\s*=\s*{re.escape(value)}(?:[\s'\"]|$)",
            source["fix_text"],
        ), control_id
    ssh_controls = {case[1] for case in SSH_CASES}
    for control_id in ssh_controls:
        row = mapping_by_control[control_id]
        assert row["ansible_query_id"] == SSH_QUERY_ID
        assert row["ansible_assessment"].startswith("IMPLEMENTED INFO")
        assert "ansible.builtin.lineinfile" in row["ansible_collection_module_property"]
        assert "2.20.12" in row["ansible_schema_version_source"]
        assert row["ansible_expected_behavior"]
        assert row["ansible_documented_defaults"]
        assert row["ansible_missing_null_unknown_expression"]
        assert row["ansible_predicate_and_fixtures"]
    for parameter, control_id, version, value in SSH_CASES:
        source = source_by_control[control_id]
        assert source["rule_version"] == version
        assert re.search(
            rf"{re.escape(parameter)}\s+{re.escape(value)}(?:[\s'\".]|$)",
            source["fix_text"],
        ), control_id
    account_controls = {case[1] for case in ACCOUNT_CASES}
    for control_id in account_controls:
        row = mapping_by_control[control_id]
        assert row["ansible_query_id"] == ACCOUNT_POLICY_QUERY_ID
        assert row["ansible_assessment"].startswith("IMPLEMENTED INFO:")
        assert "ansible.builtin.lineinfile" in row["ansible_collection_module_property"]
        assert "2.20.12" in row["ansible_schema_version_source"]
        assert row["ansible_expected_behavior"]
        assert row["ansible_documented_defaults"]
        assert row["ansible_missing_null_unknown_expression"]
        assert row["ansible_predicate_and_fixtures"]
    for parameter, control_id, version, value, _ in ACCOUNT_CASES:
        source = source_by_control[control_id]
        assert source["rule_version"] == version
        if value:
            assert re.search(
                rf"{re.escape(parameter)}(?:\s*=\s*|\s+){re.escape(value)}(?:[\s'\"]|$)",
                source["fix_text"],
            ), control_id
        else:
            assert re.search(
                rf"\b{re.escape(parameter)}\b",
                source["fix_text"],
            ), control_id
    for control_id, version, field, expected in FILE_CONTROL_CASES:
        row = mapping_by_control[control_id]
        source = source_by_control[control_id]
        assert row["ansible_query_id"] == SSH_FILE_METADATA_QUERY_ID
        assert row["ansible_assessment"].startswith("IMPLEMENTED INFO, PARTIAL:")
        for module in (
            "ansible.builtin.file",
            "ansible.builtin.copy",
            "ansible.builtin.template",
            "ansible.builtin.assemble",
            "ansible.builtin.get_url",
            "ansible.builtin.lineinfile",
            "ansible.builtin.blockinfile",
        ):
            assert module in row["ansible_collection_module_property"]
        assert "2.20.12" in row["ansible_schema_version_source"]
        assert row["ansible_expected_behavior"]
        assert row["ansible_documented_defaults"]
        assert row["ansible_missing_null_unknown_expression"]
        assert row["ansible_predicate_and_fixtures"]
        assert source["rule_version"] == version
        if field in {"owner", "group"}:
            assert expected in source["fix_text"]
            assert "/etc/ssh/sshd_config" in source["check_text"]
            assert "/etc/ssh/sshd_config.d" in source["check_text"]
        else:
            assert "ssh_host_" in source["check_text"]
    systemd_cad = mapping_by_control["V-257784"]
    systemd_source = source_by_control["V-257784"]
    assert systemd_source["rule_id"] == "SV-257784r1262100_rule"
    assert "CtrlAltDelBurstAction=none" in systemd_source["fix_text"]
    assert systemd_cad["ansible_query_id"] == SYSTEMD_CAD_QUERY_ID
    assert systemd_cad["ansible_assessment"].startswith("IMPLEMENTED INFO, PARTIAL:")
    for module in (
        "ansible.builtin.lineinfile",
        "ansible.builtin.copy",
        "ansible.builtin.blockinfile",
        "ansible.builtin.template",
        "ansible.builtin.replace",
        "ansible.builtin.assemble",
        "ansible.builtin.get_url",
        "community.general.ini_file",
    ):
        assert module in systemd_cad["ansible_collection_module_property"]
    assert "2.20.12" in systemd_cad["ansible_schema_version_source"]
    assert "14.1.0" in systemd_cad["ansible_schema_version_source"]
    for field in (
        "ansible_expected_behavior",
        "ansible_documented_defaults",
        "ansible_missing_null_unknown_expression",
        "ansible_predicate_and_fixtures",
        "unobservable_or_remaining",
    ):
        assert systemd_cad[field]
    banner_source = source_by_control["V-257779"]
    banner_mapping = mapping_by_control["V-257779"]
    assert banner_source["rule_id"] == "SV-257779r1268215_rule"
    assert banner_source["rule_version"] == "RHEL-09-211020"
    assert "/etc/issue" in banner_source["check_text"]
    assert "interests--not" in banner_source["check_text"]
    assert "interests -- not" in banner_source["fix_text"]
    assert banner_mapping["ansible_query_id"] == LOGIN_BANNER_QUERY_ID
    assert banner_mapping["ansible_assessment"].startswith(
        "IMPLEMENTED INFO, PARTIAL:"
    )
    for module in (
        "ansible.builtin.copy",
        "ansible.builtin.lineinfile",
        "ansible.builtin.blockinfile",
        "ansible.builtin.template",
        "ansible.builtin.assemble",
        "ansible.builtin.get_url",
        "ansible.builtin.replace",
    ):
        assert module in banner_mapping["ansible_collection_module_property"]
    for alias in ("path", "dest", "destfile", "name"):
        assert alias in banner_mapping["ansible_collection_module_property"]
    assert "2.20.12" in banner_mapping["ansible_schema_version_source"]
    for field in (
        "ansible_expected_behavior",
        "ansible_documented_defaults",
        "ansible_missing_null_unknown_expression",
        "ansible_predicate_and_fixtures",
        "unobservable_or_remaining",
    ):
        assert banner_mapping[field]
    rpm_verification = mapping_by_control["V-257999"]
    assert not rpm_verification["ansible_query_id"]
    assert rpm_verification["ansible_assessment"].startswith(
        "ASSESSED, RUNTIME BLOCKER:"
    )
    assert "rpm --verify openssh-server" in rpm_verification["ansible_assessment"]
    assert "command_module.html" in rpm_verification["ansible_schema_version_source"]
    assert "shell_module.html" in rpm_verification["ansible_schema_version_source"]
    assert all(row["terraform_assessment"].startswith("unassessed") for row in mapping)
    if args.official_archive:
        verify_archive(args.official_archive, source, inventory)
    print("RHEL 9 STIG V2R10: 445 source records and mapping rows validated")


if __name__ == "__main__":
    main()
