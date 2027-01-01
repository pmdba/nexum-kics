#!/usr/bin/env python3
"""Validate the Kubernetes STIG source inventory and query mappings."""

import argparse
import csv
import hashlib
import json
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTROL_QUERY_IDS = {
    "V-242383": {
        "terraform": "6a292383-2b9c-4810-8d70-242383000001",
        "ansible": "6a292383-2b9c-4810-8d70-242383000002",
    },
    "V-242414": {
        "terraform": "6a292414-2b9c-4810-8d70-242414000001",
        "ansible": "6a292414-2b9c-4810-8d70-242414000002",
    },
    "V-242415": {
        "terraform": "6a292415-2b9c-4810-8d70-242415000001",
        "ansible": "6a292415-2b9c-4810-8d70-242415000002",
    },
    "V-242417": {
        "terraform": "6a292417-2b9c-4810-8d70-242417000001",
        "ansible": "6a292417-2b9c-4810-8d70-242417000002",
    },
    "V-242437": {
        "terraform": "6a292437-2b9c-4810-8d70-242437000001",
        "ansible": "6a292437-2b9c-4810-8d70-242437000002",
    },
    "V-274884": {
        "terraform": "6a274884-2b9c-4810-8d70-274884000001",
        "ansible": "6a274884-2b9c-4810-8d70-274884000002",
    },
    "V-242452": {"ansible": "6a292452-2b9c-4810-8d70-242452000002"},
    "V-242456": {"ansible": "6a292452-2b9c-4810-8d70-242452000002"},
    "V-242453": {"ansible": "6a292453-2b9c-4810-8d70-242453000002"},
    "V-242457": {"ansible": "6a292453-2b9c-4810-8d70-242453000002"},
    "V-274882": {"terraform": "6a274882-2b9c-4810-8d70-274882000001"},
}


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def normalized(value):
    return " ".join(value.split())


def verify_archive(path, source, inventory):
    archive_bytes = path.read_bytes()
    assert hashlib.sha256(archive_bytes).hexdigest() == source["official_archive_sha256"]
    with zipfile.ZipFile(path) as archive:
        names = [
            name for name in archive.namelist()
            if name.endswith("/" + source["source_xccdf_filename"])
        ]
        assert len(names) == 1, names
        xccdf = archive.read(names[0])
    assert hashlib.sha256(xccdf).hexdigest() == source["official_xccdf_sha256"]
    namespace = {"x": "http://checklists.nist.gov/xccdf/1.1"}
    root = ET.fromstring(xccdf)
    rules = {
        rule.get("id"): rule
        for rule in root.findall(".//x:Rule", namespace)
    }
    assert len(rules) == source["control_count"], len(rules)
    by_id = {row["control_id"]: row for row in inventory}
    assert set(rules) == {row["rule_id"] for row in inventory}
    for row in inventory:
        rule = rules[row["rule_id"]]
        description = rule.find("x:description", namespace)
        assert description is not None, (row["control_id"], "requirement_detail")
        description_fragment = ET.fromstring(f"<root>{description.text or ''}</root>")
        discussion = description_fragment.find("VulnDiscussion")
        assert discussion is not None, (row["control_id"], "VulnDiscussion")
        fields = {
            "rule_version": rule.find("x:version", namespace),
            "title": rule.find("x:title", namespace),
            "source_check": rule.find(".//x:check-content", namespace),
            "source_fix": rule.find("x:fixtext", namespace),
        }
        for field, element in fields.items():
            assert element is not None, (row["control_id"], field)
            actual = normalized("".join(element.itertext()))
            assert actual == normalized(row[field]), (
                row["control_id"], field, actual, row[field]
            )
        requirement = normalized("".join(discussion.itertext()))
        assert requirement == normalized(row["requirement_detail"]), (
            row["control_id"], "requirement_detail", requirement, row["requirement_detail"]
        )
    print(f"Official archive reconciled: {len(rules)} Kubernetes STIG rules.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--official-archive", type=Path)
    args = parser.parse_args()
    manifest = json.loads((ROOT / "docs/source-manifest.json").read_text())
    source = manifest["kubernetes"]
    assert source["version"] == "V2R6"
    assert source["release_date"] == "Release: 6 Benchmark Date: 01 Apr 2026"
    assert source["control_count"] == 92
    assert source["source_archive_url"] == (
        "https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/"
        "U_Kubernetes_V2R6_STIG.zip"
    )
    assert source["official_archive_status"].startswith("Retrieved from the Cyber Exchange")

    inventory = read_csv(ROOT / "docs/kubernetes-stig-inventory.csv")
    mapping = read_csv(ROOT / "docs/kubernetes-stig-mapping.csv")
    assert len(inventory) == len(mapping) == source["control_count"]
    assert len({row["control_id"] for row in inventory}) == source["control_count"]
    assert len({row["rule_id"] for row in inventory}) == source["control_count"]
    source_by_control = {row["control_id"]: row for row in inventory}
    mapping_by_control = {row["control_id"]: row for row in mapping}
    shared = {
        row["control_id"]: row
        for row in read_csv(ROOT / "docs/control-inventory.csv")
        if row["guide"] == source["guide"]
    }
    assert set(source_by_control) == set(mapping_by_control) == set(shared)

    for control_id, row in source_by_control.items():
        mapped = mapping_by_control[control_id]
        assert mapped["rule_id"] == row["rule_id"]
        assert mapped["rule_version"] == row["rule_version"]
        assert mapped["title"] == row["title"]
        assert mapped["classification"] == row["classification"] == shared[control_id]["classification"]
        assert mapped["source_location"].endswith(
            f"Rule[@id='{row['rule_id']}']"
        )
        assert row["source_status"].startswith("Verified against official archive")
        assert shared[control_id]["source_archive_url"] == source["source_archive_url"]

    partial = {control for control, row in source_by_control.items()
               if row["classification"] == "partially checkable"}
    assert partial == set(CONTROL_QUERY_IDS), partial
    assert all(
        row["classification"] in {"partially checkable", "manual/runtime"}
        for row in source_by_control.values()
    )

    metadata_ids = []
    description_ids = []
    for platform, field in (("Terraform", "terraform"), ("Ansible", "ansible")):
        for control_id, query_ids in CONTROL_QUERY_IDS.items():
            if field not in query_ids:
                continue
            row = mapping_by_control[control_id]
            metadata = next(
                json.loads(path.read_text())
                for path in (ROOT / "queries" / field / "kubernetes").glob("*/metadata.json")
                if json.loads(path.read_text())["id"] == query_ids[field]
            )
            assert row[f"{field}_query_id"] == query_ids[field]
            assert row[f"{field}_status"].startswith("IMPLEMENTED PARTIAL:")
            assert metadata["platform"] == platform
            assert metadata["severity"] == "INFO"
            assert metadata["descriptionUrl"] == source["source_archive_url"]
            query_dir = next(
                path.parent
                for path in (ROOT / "queries" / field / "kubernetes").glob("*/metadata.json")
                if json.loads(path.read_text())["id"] == query_ids[field]
            )
            assert (query_dir / "query.rego").is_file()
            assert (query_dir / "test" / "positive_expected_result.json").is_file()
            metadata_ids.append(metadata["id"])
            description_ids.append(metadata["descriptionID"])
    if args.official_archive:
        verify_archive(args.official_archive, source, inventory)
    print("Kubernetes STIG inventory: 92 controls; 11 controls have tested partial review mappings.")


if __name__ == "__main__":
    main()
