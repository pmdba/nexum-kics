#!/usr/bin/env python3
"""Verify the Database SRG V4R6 inventory and mapping ledger."""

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


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def normalized(element):
    return " ".join("".join(element.itertext()).split()) if element is not None else ""


def vulnerability_discussion(rule):
    description = html.unescape(
        rule.findtext("x:description", default="", namespaces=NS)
    )
    match = re.search(r"<VulnDiscussion>(.*?)</VulnDiscussion>", description, re.S)
    return " ".join(re.sub(r"<[^>]+>", " ", match.group(1)).split()) if match else ""


def verify_archive(path, source, inventory):
    archive_bytes = path.read_bytes()
    assert hashlib.sha256(archive_bytes).hexdigest() == source["source_archive_sha256"]
    with zipfile.ZipFile(path) as archive:
        names = [
            name for name in archive.namelist()
            if name.endswith("/" + source["source_xccdf_filename"])
        ]
        assert len(names) == 1, names
        xccdf = archive.read(names[0])
    assert hashlib.sha256(xccdf).hexdigest() == source["official_xccdf_sha256"]
    benchmark = ET.fromstring(xccdf)
    rules = {
        "V-" + rule.get("id").split("-")[1].split("r")[0]: rule
        for rule in benchmark.findall(".//x:Rule", NS)
    }
    assert set(rules) == {row["control_id"] for row in inventory}
    lines = xccdf.decode("utf-8").splitlines()
    for row in inventory:
        rule = rules[row["control_id"]]
        assert rule.get("id") == row["rule_id"]
        assert rule.get("severity") == row["severity"]
        assert normalized(rule.find("x:version", NS)) == row["rule_version"]
        assert normalized(rule.find("x:title", NS)) == row["full_requirement"]
        assert normalized(rule.find("x:check", NS)) == row["check_text"]
        assert normalized(rule.find("x:fixtext", NS)) == row["fix_text"]
        assert vulnerability_discussion(rule) == row["vulnerability_discussion"]
        source_line = int(row["source_location"].split(":", 1)[1].split(" ", 1)[0])
        assert source_line <= len(lines)
        assert row["rule_id"] in lines[source_line - 1]
    print(f"Official archive: {len(rules)} rule records and full source text match")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--official-archive", type=Path)
    args = parser.parse_args()

    manifest = json.loads((ROOT / "docs/source-manifest.json").read_text())
    source = manifest["database"]
    assert source["guide"] == "Database Security Requirements Guide"
    assert source["version"] == "V4R6"
    assert source["release_date"] == "Release: 6 Benchmark Date: 30 Sep 2026"
    assert source["control_count"] == 142
    assert source["source_catalog_url"] == "https://www.cyber.mil/stigs/downloads"
    assert source["source_archive_url"] == (
        "https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/"
        "U_Database_V4R6_SRG.zip"
    )
    assert source["official_archive_retrieved_date"] == "2026-12-31"
    assert source["xccdf_status"] == "accepted"
    assert source["official_archive_status"].startswith(
        "Retrieved directly from the Cyber Exchange catalog archive URL"
    )

    inventory = read_csv(ROOT / "docs/database-stig-inventory.csv")
    mapping = read_csv(ROOT / "docs/database-stig-mapping.csv")
    aggregate = [
        row for row in read_csv(ROOT / "docs/control-inventory.csv")
        if row["guide"] == source["guide"]
    ]
    assert len(inventory) == len(mapping) == len(aggregate) == source["control_count"]
    assert len({row["control_id"] for row in inventory}) == source["control_count"]
    assert len({row["rule_id"] for row in inventory}) == source["control_count"]
    assert all(row["check_text"] and row["fix_text"] for row in inventory)
    assert all(row["vulnerability_discussion"] for row in inventory)
    assert all(row["source_archive_url"] == source["source_archive_url"] for row in inventory)
    assert all(row["source_archive_sha256"] == source["source_archive_sha256"] for row in inventory)
    assert all(row["source_xccdf_sha256"] == source["official_xccdf_sha256"] for row in inventory)
    assert all(row["source_verification"].startswith("Verified against official archive") for row in inventory)
    assert all(row["source_location"].startswith(source["source_xccdf_filename"] + ":") for row in inventory)

    inventory_by_control = {row["control_id"]: row for row in inventory}
    mapping_by_control = {row["control_id"]: row for row in mapping}
    aggregate_by_control = {row["control_id"]: row for row in aggregate}
    assert set(inventory_by_control) == set(mapping_by_control) == set(aggregate_by_control)
    for control_id, row in inventory_by_control.items():
        mapped = mapping_by_control[control_id]
        general = aggregate_by_control[control_id]
        assert mapped["rule_id"] == row["rule_id"]
        assert mapped["rule_version"] == row["rule_version"]
        assert mapped["full_requirement"] == row["full_requirement"]
        assert mapped["classification"] == row["classification"]
        assert general["rule_id"] == row["rule_id"]
        assert general["rule_version"] == row["rule_version"]
        assert general["title"] == row["full_requirement"]
        assert not general["source_xccdf_mirror"]
        assert general["enumeration_status"].startswith(
            "Verified against official archive retrieved 2026-12-31"
        )
        assert mapped["coverage_status"]
        assert mapped["expected_behavior"]
        assert mapped["documented_defaults"]
        assert mapped["missing_null_unknown_expression_handling"]
        assert mapped["not_observable_or_remaining"]

    version = mapping_by_control["V-278969"]
    assert version["coverage_status"].startswith("implemented INFO")
    assert "aws_db_instance" in version["terraform_representations"]
    assert "engine_version" in version["terraform_representations"]
    assert "community.postgresql" not in version["terraform_representations"]
    assert "fdcb75d6-2f10-5d28-b4b3-1f3afb21f954" in version["query_ids"]
    assert "0f6a234c-d5f9-531e-9fe0-92b881bf3a08" in version["query_ids"]
    assert "rds_cluster" in version["ansible_representations"]
    assert "engine_version" in version["ansible_representations"]

    session_limit = mapping_by_control["V-206519"]
    assert session_limit["coverage_status"].startswith("implemented INFO")
    assert "04374635-57ce-50e6-8de3-ffcd0dfe52c2" in session_limit["query_ids"]
    assert "1a1820aa-c5f6-5f38-b0ad-2da19e3e9600" in session_limit["query_ids"]
    assert "cdf9ec7f-50a9-478d-b7a3-3ead3d8ffce0" in session_limit["query_ids"]
    assert "1cdf47ba-d899-4833-94c5-8c63da1bbbd2" in session_limit["query_ids"]
    assert "mysql_user.max_user_connections" in session_limit["terraform_representations"]
    assert "resource_limits.MAX_USER_CONNECTIONS" in session_limit["ansible_representations"]
    assert "mysql_variables" in session_limit["ansible_representations"]

    password_policy = mapping_by_control["V-206555"]
    assert password_policy["coverage_status"].startswith("implemented INFO")
    assert "default_password_lifetime" in password_policy["ansible_representations"]
    assert "password_history" in password_policy["ansible_representations"]
    assert "5c52e979-7c0d-4511-a8a1-93f84f888f4f" in password_policy["query_ids"]
    assert "password_expire_interval" in password_policy["ansible_representations"]

    for control_id in ("V-206523", "V-206527", "V-206616", "V-206624"):
        audit = mapping_by_control[control_id]
        assert audit["coverage_status"].startswith("implemented INFO")
        assert "pgaudit.log" in audit["ansible_representations"]
        assert "a972c46b-50a9-4bb7-a8e0-b4bad33cd88b" in audit["query_ids"]
        assert "google_sql_database_instance" in audit["terraform_representations"]
        assert "gcp_sql_instance" in audit["ansible_representations"]
        assert "cb27a23b-c1d9-4288-9952-e8849fd91936" in audit["query_ids"]

    authentication = mapping_by_control["V-206520"]
    assert authentication["classification"] == "partially checkable"
    assert authentication["coverage_status"].startswith("implemented INFO partial")
    assert "aws_db_instance.iam_database_authentication_enabled" in authentication["terraform_representations"]
    assert "aws_rds_cluster.iam_database_authentication_enabled" in authentication["terraform_representations"]
    assert "rds_cluster enable_iam_database_authentication" in authentication["ansible_representations"]
    assert "8b060588-e2da-57fb-bce1-89d330f848d6" in authentication["query_ids"]
    assert "93d03b61-b14a-5c89-8099-27b3d5459223" in authentication["query_ids"]

    for control_id in ("V-206570", "V-206604", "V-206605"):
        encryption = mapping_by_control[control_id]
        assert encryption["coverage_status"].startswith("implemented INFO")
        assert "azurerm_mssql_database.transparent_data_encryption_enabled" in encryption["terraform_representations"]
        assert "google_sql_database_instance.encryption_key_name" in encryption["terraform_representations"]
        assert "google.cloud.gcp_sql_instance.disk_encryption_configuration.kms_key_name" in encryption["ansible_representations"]
        assert "1b0157e9-a7cb-58bd-a751-33309801f89f" in encryption["query_ids"]
        assert "1634ca5b-488a-5bb0-9eac-681eef650c2f" in encryption["query_ids"]

    audit_export = mapping_by_control["V-206642"]
    assert audit_export["coverage_status"].startswith("implemented INFO")
    assert "d9e848b3-a5cc-5b9f-b927-da162192ceee" in audit_export["query_ids"]
    assert "61a104a8-33f9-540d-ba73-8f64bda884e1" in audit_export["query_ids"]
    assert "actual delivery" in audit_export["not_observable_or_remaining"]

    grants = mapping_by_control["V-206521"]
    assert grants["coverage_status"].startswith("implemented INFO")
    assert "postgresql_grant.privileges" in grants["terraform_representations"]
    assert "postgresql_grant_role" in grants["terraform_representations"]
    assert "postgresql_role.roles" in grants["terraform_representations"]
    assert "postgresql_role.superuser" in grants["terraform_representations"]
    assert "mysql_grant.roles" in grants["terraform_representations"]
    assert "postgresql_privs" in grants["ansible_representations"]
    assert "postgresql_membership" in grants["ansible_representations"]
    assert "postgresql_user.role_attr_flags" in grants["ansible_representations"]
    assert "mysql_role.priv/members" in grants["ansible_representations"]
    assert "b07cd136-6b36-555c-881b-92f9626c5bbe" in grants["query_ids"]
    assert "b36d8e0b-d31b-591e-9b54-06266753a33e" in grants["query_ids"]

    ownership = mapping_by_control["V-206547"]
    assert ownership["classification"] == "partially checkable"
    assert ownership["coverage_status"].startswith("implemented INFO")
    assert "postgresql_database.owner" in ownership["terraform_representations"]
    assert "postgresql_owner" in ownership["ansible_representations"]
    assert "52d542b3-2a60-5607-821a-00159a0d2396" in ownership["query_ids"]
    assert "6ddb3978-4c76-5d41-8a5c-2d63a87db81f" in ownership["query_ids"]

    ddl = mapping_by_control["V-206548"]
    assert ddl["coverage_status"].startswith("implemented INFO partial")
    assert "postgresql_schema.policy.create" in ddl["terraform_representations"]
    assert "52932f76-4828-55b7-9d40-0dfa96811825" in ddl["query_ids"]
    assert "92991306-9113-5d0f-97e4-dc729797f0e4" in ddl["query_ids"]

    if args.official_archive:
        verify_archive(args.official_archive, source, inventory)
    print(f"Database SRG inventory/mapping: {len(inventory)} distinct controls verified")


if __name__ == "__main__":
    main()
