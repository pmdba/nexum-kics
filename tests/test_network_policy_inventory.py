#!/usr/bin/env python3
"""Check completeness and provenance of the NIP control register."""

import argparse
import csv
import hashlib
import json
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def verify_official_archive(path, source, mapping):
    assert hashlib.sha256(path.read_bytes()).hexdigest() == source["source_archive_sha256"]
    with zipfile.ZipFile(path) as archive:
        names = [name for name in archive.namelist() if name.endswith("/" + source["source_xccdf_filename"])]
        assert len(names) == 1, names
        data = archive.read(names[0])
    assert hashlib.sha256(data).hexdigest() == source["official_xccdf_sha256"]
    assert hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest() == source["source_xccdf_blob_sha"]
    namespace = {"x": "http://checklists.nist.gov/xccdf/1.1"}
    root = ET.fromstring(data)
    rules = {
        group.get("id"): rule
        for group in root.findall("x:Group", namespace)
        if (rule := group.find("x:Rule", namespace)) is not None
    }
    assert set(rules) == {row["control_id"] for row in mapping}
    for row in mapping:
        rule = rules[row["control_id"]]
        assert rule.get("id") == row["rule_id"]
        assert rule.get("severity") == row["severity"]
        for tag, field in (
            ("version", "rule_version"), ("title", "full_requirement_title"),
            ("check", "source_check_text"), ("fixtext", "source_fix_text"),
        ):
            element = rule.find(f"x:{tag}", namespace)
            assert element is not None, (row["control_id"], tag)
            assert " ".join("".join(element.itertext()).split()) == row[field], (
                row["control_id"], field
            )
    print(f"Official archive: {len(rules)} rules and full mapped source text match")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--official-archive", type=Path, help="Reconcile against a downloaded official archive")
    args = parser.parse_args()
    manifest = json.loads((ROOT / "docs/source-manifest.json").read_text())
    source = manifest["network_policy"]
    assert source["version"] == "V10R7"
    assert source["release_date"] == "Release: 7 Benchmark Date: 24 Oct 2024"
    assert source["control_count"] == 67
    assert source["xccdf_status_date"] == "2024-08-02"
    assert source["source_catalog_url"] == "https://www.cyber.mil/stigs/downloads"
    assert source["source_archive_url"] == (
        "https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/"
        "U_Network_Infrastructure_Policy_V10R7_STIG.zip"
    )
    assert source["source_xccdf_filename"] == (
        "U_Network_Infrastructure_Policy_STIG_V10R7_Manual-xccdf.xml"
    )
    assert source["source_xccdf_commit"] == (
        "2cc594781a66d762afd599fc031adc770feadad0"
    )
    assert source["source_xccdf_commit_date"] == "2026-04-28"
    assert source["source_xccdf_blob_sha"] == "0a539dcdf3da306f59ea1b68c070d59a9417af5f"
    assert source["current_official_release_status"].startswith("Verified")
    assert source["official_archive_status"].startswith("Retrieved")

    aggregate = read_csv(ROOT / "docs/control-inventory.csv")
    assert all(None not in row and all(value is not None for value in row.values()) for row in aggregate)
    inventory = [row for row in aggregate if row["guide"] == source["guide"]]
    mapping = read_csv(ROOT / "docs/network-policy-mapping.csv")
    assert len(inventory) == len(mapping) == source["control_count"]
    assert len({row["control_id"] for row in inventory}) == source["control_count"]
    assert len({row["rule_id"] for row in inventory}) == source["control_count"]
    assert all(
        row["source_archive_url"] == source["source_archive_url"]
        for row in inventory
    )
    assert all(
        row["source_xccdf_mirror"] == source["source_xccdf_mirror"]
        for row in inventory
    )

    index = {row["control_id"]: row for row in inventory}
    for row in mapping:
        source_row = index[row["control_id"]]
        assert row["rule_id"] == source_row["rule_id"]
        assert row["rule_version"] == source_row["rule_version"]
        assert row["full_requirement_title"] == source_row["title"]
        assert row["source_location"].endswith(f"Rule[@id='{row['rule_id']}']")
        assert row["classification"] == source_row["classification"]
        assert row["classification"] in {"partially checkable", "manual/runtime"}
        assert row["source_status"].startswith("Verified:")
        for field in (
            "source_check_text",
            "source_fix_text",
            "terraform_mapping_status",
            "terraform_resource_property",
            "terraform_provider_version_and_source",
            "terraform_expected_behavior",
            "terraform_documented_defaults",
            "terraform_missing_null_unknown_expression",
            "terraform_predicate_and_fixtures",
            "ansible_mapping_status",
            "ansible_module_property",
            "ansible_collection_version_and_source",
            "ansible_expected_behavior",
            "ansible_documented_defaults",
            "ansible_missing_null_unknown_expression",
            "ansible_predicate_and_fixtures",
            "unobservable_evidence",
        ):
            assert row[field], (row["control_id"], field)

    counts = Counter(row["classification"] for row in mapping)
    assert counts == {"partially checkable": 47, "manual/runtime": 20}, counts
    by_control = {row["control_id"]: row for row in mapping}
    assert "a minimum of thirty days" in by_control["V-251362"]["source_check_text"]
    assert "deny-by-default" in by_control["V-251368"]["source_fix_text"]
    for control_id in ("V-251338", "V-251358", "V-251360", "V-251367", "V-251368"):
        assert by_control[control_id]["terraform_mapping_status"].startswith(
            "IMPLEMENTED PARTIAL:"
        )
        assert by_control[control_id]["ansible_mapping_status"].startswith(
            "IMPLEMENTED PARTIAL:"
        )
    assert "e806f054-0f68-4ad8-83e8-a3b4f20f04d9" in (
        by_control["V-251358"]["terraform_predicate_and_fixtures"]
    )
    assert "ecfd65af-7424-4d3f-8d72-66ccd78f9ade" in (
        by_control["V-251368"]["ansible_predicate_and_fixtures"]
    )
    assert "c641571b-9cb2-4686-b3d2-9d72d0e86b66" in (
        by_control["V-251368"]["terraform_predicate_and_fixtures"]
    )
    assert "1ab7db9c-a324-4bca-999b-efec5f3ce103" in (
        by_control["V-251368"]["terraform_predicate_and_fixtures"]
    )
    assert "347527cc-0251-4c5b-b021-c20379534525" in (
        by_control["V-251368"]["ansible_predicate_and_fixtures"]
    )
    assert "6af11c6b-1253-4edc-94f8-7853e1833a4d" in (
        by_control["V-251338"]["terraform_predicate_and_fixtures"]
    )
    assert "a7e625f5-4ea0-44a7-b734-296123755ed0" in (
        by_control["V-251338"]["ansible_predicate_and_fixtures"]
    )
    assert "6af11c6b-1253-4edc-94f8-7853e1833a4d" in (
        by_control["V-251367"]["terraform_predicate_and_fixtures"]
    )
    assert "a7e625f5-4ea0-44a7-b734-296123755ed0" in (
        by_control["V-251367"]["ansible_predicate_and_fixtures"]
    )
    assert "40326601-4aab-4830-88fe-277248f7525c" in (
        by_control["V-251367"]["terraform_predicate_and_fixtures"]
    )
    assert "a8049a69-5a56-41cb-be3a-6e44443c297b" in (
        by_control["V-251360"]["terraform_predicate_and_fixtures"]
    )
    assert "58cc199f-089d-4df2-9d7a-fc0322b256cf" in (
        by_control["V-251360"]["ansible_predicate_and_fixtures"]
    )
    if args.official_archive:
        verify_official_archive(args.official_archive, source, mapping)
    print("Network Infrastructure Policy STIG: 67 controls, 47 partial, 20 manual/runtime")


if __name__ == "__main__":
    main()
