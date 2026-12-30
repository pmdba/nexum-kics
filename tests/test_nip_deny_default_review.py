#!/usr/bin/env python3
"""Verify NIP V-251368 query fixtures with the pinned KICS image."""

import importlib.util
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "boundary_runner", Path(__file__).with_name("test_aws_boundary_protocols.py")
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

CASES = {
    ("terraform", "aws/nip_deny_default_review"): {
        "id": "1da21873-21c7-40c8-8456-cde917425338",
        "files": 5,
        "count": 5,
        "per_file": {"positive.tf": 2, "unknown.tf": 2, "dynamic.tf": 1},
    },
    ("terraform", "azure/nip_deny_default_review"): {
        "id": "b81608cb-e442-4968-9a67-1d05bb0be632",
        "files": 5,
        "count": 7,
        "per_file": {
            "positive.tf": 2,
            "multiple.tf": 2,
            "unknown.tf": 2,
            "dynamic.tf": 1,
        },
    },
    ("terraform", "azure/nip_firewall_policy_allow_review"): {
        "id": "ba0b0cae-fd62-44a7-be0d-eebd2b7bba10",
        "files": 4,
        "count": 5,
        "exact": {
            "dynamic.tf": [
                (5, "azurerm_firewall_policy_rule_collection_group[dynamic].network_rule_collection", "Azure Firewall Policy network_rule_collection collection is dynamic and unresolved. NIP V-251368 applicability and effective policy require review.")
            ],
            "positive.tf": [
                (5, "azurerm_firewall_policy_rule_collection_group[allow_network].network_rule_collection[0]", "Azure Firewall Policy filter collection action=allow; collection_type=network_rule_collection. NIP V-251368 applicability, complete policy and effective traffic require review."),
                (23, "azurerm_firewall_policy_rule_collection_group[allow_application].application_rule_collection[0]", "Azure Firewall Policy filter collection action=allow; collection_type=application_rule_collection. NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
            "unknown.tf": [
                (16, "azurerm_firewall_policy_rule_collection_group[missing_action].application_rule_collection[0]", "Azure Firewall Policy filter collection action=unknown; collection_type=application_rule_collection. NIP V-251368 applicability, complete policy and effective traffic require review."),
                (5, "azurerm_firewall_policy_rule_collection_group[unknown_action].network_rule_collection[0]", "Azure Firewall Policy filter collection action=unknown; collection_type=network_rule_collection. NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
        },
    },
    ("terraform", "gcp/nip_deny_default_review"): {
        "id": "2f4efc25-3e7b-4afc-85a3-01536f5c2754",
        "files": 5,
        "count": 8,
        "per_file": {
            "positive.tf": 2,
            "multiple.tf": 2,
            "unknown.tf": 3,
            "dynamic.tf": 1,
        },
    },
    ("terraform", "gcp/nip_network_firewall_policy_allow_review"): {
        "id": "1ab7db9c-a324-4bca-999b-efec5f3ce103",
        "files": 4,
        "count": 5,
        "exact": {
            "dynamic.tf": [
                (1, "google_compute_network_firewall_policy_rule[dynamic_action]", "Google Cloud Network Firewall Policy action=unknown; disabled=false (documented provider default). NIP V-251368 applicability, complete policy and effective traffic require review.")
            ],
            "positive.tf": [
                (10, "google_compute_network_firewall_policy_rule[allow_default_enabled]", "Google Cloud Network Firewall Policy action=allow; disabled=false (documented provider default). NIP V-251368 applicability, complete policy and effective traffic require review."),
                (1, "google_compute_network_firewall_policy_rule[allow_ingress]", "Google Cloud Network Firewall Policy action=allow; disabled=false (documented provider default). NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
            "unknown.tf": [
                (9, "google_compute_network_firewall_policy_rule[unknown_disabled]", "Google Cloud Network Firewall Policy action=allow; disabled=unknown. NIP V-251368 applicability, complete policy and effective traffic require review."),
                (1, "google_compute_network_firewall_policy_rule[unknown_action]", "Google Cloud Network Firewall Policy action=unknown; disabled=false (documented provider default). NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
        },
    },
    ("terraform", "oci/nip_deny_default_review"): {
        "id": "defd3257-500d-450d-acdd-cd7823cccb12",
        "files": 5,
        "count": 7,
        "per_file": {
            "positive.tf": 2,
            "multiple.tf": 2,
            "unknown.tf": 2,
            "dynamic.tf": 1,
        },
    },
    ("ansible", "aws/nip_deny_default_review"): {
        "id": "21a6ad54-3e49-4e90-8ca7-83dd3194e4ce",
        "files": 6,
        "count": 9,
        "per_file": {
            "positive.yaml": 2,
            "multiple.yaml": 2,
            "unknown.yaml": 2,
            "dynamic.yaml": 2,
            "default_egress.yaml": 1,
        },
    },
    ("ansible", "azure/nip_deny_default_review"): {
        "id": "1f988df6-c892-44ec-996d-a519145f1a7c",
        "files": 5,
        "count": 7,
        "per_file": {
            "positive.yaml": 2,
            "multiple.yaml": 2,
            "unknown.yaml": 2,
            "dynamic.yaml": 1,
        },
    },
    ("ansible", "azure/nip_firewall_policy_allow_review"): {
        "id": "347527cc-0251-4c5b-b021-c20379534525",
        "files": 4,
        "count": 5,
        "exact": {
            "dynamic.yaml": [
                (9, "name={{Configure dynamic filter collections}}.{{azure.azcollection.azure_rm_firewallpolicyrulecollectiongroup}}.rule_collections", "Azure Firewall Policy rule collections are unresolved; task state=present (default). NIP V-251368 applicability and effective policy require review.")
            ],
            "positive.yaml": [
                (20, "name={{Allow application collection}}.{{azure_rm_firewallpolicyrulecollectiongroup}}.rule_collections[0]", "Azure Firewall Policy filter collection action=allow; task state=present (default). NIP V-251368 applicability, complete policy and effective traffic require review."),
                (10, "name={{Allow network collection}}.{{azure.azcollection.azure_rm_firewallpolicyrulecollectiongroup}}.rule_collections[0]", "Azure Firewall Policy filter collection action=allow; task state=present (default). NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
            "unknown.yaml": [
                (14, "name={{Filter action is missing}}.{{azure_rm_firewallpolicyrulecollectiongroup}}.rule_collections[0]", "Azure Firewall Policy filter collection action=unknown; task state=present (default). NIP V-251368 applicability, complete policy and effective traffic require review."),
                (8, "name={{Filter action is unresolved}}.{{azure.azcollection.azure_rm_firewallpolicyrulecollectiongroup}}.rule_collections[0]", "Azure Firewall Policy filter collection action=unknown; task state=present (default). NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
        },
    },
    ("ansible", "gcp/nip_deny_default_review"): {
        "id": "9c864b57-6079-440f-ac5f-9bd831b70221",
        "files": 5,
        "count": 6,
        "per_file": {
            "positive.yaml": 1,
            "multiple.yaml": 2,
            "unknown.yaml": 2,
            "dynamic.yaml": 1,
        },
    },
    ("ansible", "oci/nip_deny_default_review"): {
        "id": "107798cc-fd9e-44f0-bf9a-3b03c5105e85",
        "files": 5,
        "count": 7,
        "per_file": {
            "positive.yaml": 2,
            "multiple.yaml": 2,
            "unknown.yaml": 2,
            "dynamic.yaml": 1,
        },
    },
    ("terraform", "aws/nip_network_acl_allow_review"): {
        "id": "a26c6294-4041-49a9-8c7d-2a779de17aec",
        "files": 8,
        "count": 16,
        "exact": {
            "inline_dynamic.tf": [
                (3, "aws_network_acl[dynamic].dynamic.ingress", "AWS inline network ACL ingress rules are dynamic and unresolved. NIP V-251368 applicability and effective policy require review."),
                (14, "aws_network_acl[dynamic].dynamic.egress", "AWS inline network ACL egress rules are dynamic and unresolved. NIP V-251368 applicability and effective policy require review."),
            ],
            "inline_positive.tf": [
                (4, "aws_network_acl[inline].ingress[0]", "AWS inline network ACL rule action=allow; direction=ingress; protocol=tcp. NIP V-251368 applicability, complete policy and effective traffic require review."),
                (22, "aws_network_acl[inline].egress[0]", "AWS inline network ACL rule action=allow; direction=egress; protocol=-1. NIP V-251368 applicability, complete policy and effective traffic require review."),
                (36, "aws_network_acl[attribute_rules].ingress[0]", "AWS inline network ACL rule action=allow; direction=ingress; protocol=udp. NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
            "inline_unknown.tf": [
                (3, "aws_network_acl[unknown_actions].ingress[0]", "AWS inline network ACL rule action=unknown; direction=ingress; protocol=tcp. NIP V-251368 applicability, complete policy and effective traffic require review."),
                (11, "aws_network_acl[unknown_actions].ingress[1]", "AWS inline network ACL rule action=unknown; direction=ingress; protocol=tcp. NIP V-251368 applicability, complete policy and effective traffic require review."),
                (19, "aws_network_acl[unknown_actions].egress[0]", "AWS inline network ACL rule action=unknown; direction=egress; protocol=tcp. NIP V-251368 applicability, complete policy and effective traffic require review."),
                (30, "aws_network_acl[unknown_collection].ingress", "AWS inline network ACL ingress rules are unresolved. NIP V-251368 applicability and effective policy require review."),
                (36, "aws_network_acl[unknown_item].egress[0]", "AWS inline network ACL rule action=unknown; direction=egress; protocol=unknown. NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
            "dynamic.tf": [
                (1, "aws_network_acl_rule[dynamic_action]", "AWS network ACL rule action=unknown; direction=inbound; protocol=unknown. NIP V-251368 applicability, complete policy and effective traffic require review.")
            ],
            "unknown.tf": [
                (1, "aws_network_acl_rule[missing]", "AWS network ACL rule action=unknown; direction=inbound; protocol=tcp. NIP V-251368 applicability, complete policy and effective traffic require review."),
                (7, "aws_network_acl_rule[null]", "AWS network ACL rule action=unknown; direction=inbound; protocol=tcp. NIP V-251368 applicability, complete policy and effective traffic require review."),
                (14, "aws_network_acl_rule[unknown]", "AWS network ACL rule action=unknown; direction=inbound; protocol=unknown. NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
            "positive.tf": [
                (1, "aws_network_acl_rule[ingress]", "AWS network ACL rule action=allow; direction=inbound; protocol=tcp. NIP V-251368 applicability, complete policy and effective traffic require review."),
                (9, "aws_network_acl_rule[egress]", "AWS network ACL rule action=allow; direction=outbound; protocol=-1. NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
        },
    },
    ("ansible", "aws/nip_network_acl_allow_review"): {
        "id": "323e5c69-8642-4667-88ff-9a02a93f04fd",
        "files": 4,
        "count": 5,
        "exact": {
            "dynamic.yaml": [
                (9, "name={{Configure dynamic ACL rules}}.{{ec2_vpc_nacl}}.ingress", "AWS network ACL ingress rules are unresolved; state=present. NIP V-251368 applicability and effective policy require review.")
            ],
            "positive.yaml": [
                (10, "name={{Configure ACL directions}}.{{amazon.aws.ec2_vpc_nacl}}.egress[0]", "AWS network ACL task action=allow; direction=egress; protocol=all; state=present (default). NIP V-251368 applicability, complete policy and effective traffic require review."),
                (8, "name={{Configure ACL directions}}.{{amazon.aws.ec2_vpc_nacl}}.ingress[0]", "AWS network ACL task action=allow; direction=ingress; protocol=tcp; state=present (default). NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
            "unknown.yaml": [
                (9, "name={{Unknown action}}.{{amazon.aws.ec2_vpc_nacl}}.egress[0]", "AWS network ACL task action=unknown; direction=egress; protocol=tcp; state=present (default). NIP V-251368 applicability, complete policy and effective traffic require review."),
                (7, "name={{Unknown action}}.{{amazon.aws.ec2_vpc_nacl}}.ingress[0]", "AWS network ACL task action=unknown; direction=ingress; protocol=tcp; state=present (default). NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
        },
    },
    ("terraform", "oci/nip_security_list_allow_review"): {
        "id": "535fb5a7-30d1-49bc-9946-a43881895f7d",
        "files": 4,
        "count": 5,
        "exact": {
            "dynamic.tf": [
                (1, "oci_core_security_list[dynamic].ingress_security_rules", "OCI security-list ingress rules are dynamic and unresolved. NIP V-251368 applicability and effective policy require review.")
            ],
            "positive.tf": [
                (10, "oci_core_security_list[egress].egress_security_rules[0]", "OCI security-list egress rule declares an allow entry; protocol=all. NIP V-251368 applicability, complete policy and effective traffic require review."),
                (1, "oci_core_security_list[ingress].ingress_security_rules[0]", "OCI security-list ingress rule declares an allow entry; protocol=6. NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
            "unknown.tf": [
                (10, "oci_core_security_list[null_protocol].egress_security_rules[0]", "OCI security-list egress rule declares an allow entry; protocol=unknown. NIP V-251368 applicability, complete policy and effective traffic require review."),
                (1, "oci_core_security_list[unknown_protocol].ingress_security_rules[0]", "OCI security-list ingress rule declares an allow entry; protocol=unknown. NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
        },
    },
    ("ansible", "oci/nip_security_list_allow_review"): {
        "id": "ecfd65af-7424-4d3f-8d72-66ccd78f9ade",
        "files": 4,
        "count": 5,
        "exact": {
            "dynamic.yaml": [
                (9, "name={{Configure dynamic rules}}.{{oracle.oci.oci_network_security_list}}.ingress_security_rules", "OCI security-list ingress rules are unresolved; state=present (default). NIP V-251368 applicability and effective policy require review.")
            ],
            "positive.yaml": [
                (16, "name={{Add an egress rule with short module name}}.{{oci_network_security_list}}.egress_security_rules[0]", "OCI security-list egress rule declares an allow entry; protocol=all; state=present (default). NIP V-251368 applicability, complete policy and effective traffic require review."),
                (9, "name={{Add an ingress rule}}.{{oracle.oci.oci_network_security_list}}.ingress_security_rules[0]", "OCI security-list ingress rule declares an allow entry; protocol=6; state=present. NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
            "unknown.yaml": [
                (13, "name={{Rule with null protocol and expression destination}}.{{oci_network_security_list}}.egress_security_rules[0]", "OCI security-list egress rule declares an allow entry; protocol=unknown; state=present (default). NIP V-251368 applicability, complete policy and effective traffic require review."),
                (8, "name={{Rule with unknown protocol}}.{{oracle.oci.oci_network_security_list}}.ingress_security_rules[0]", "OCI security-list ingress rule declares an allow entry; protocol=unknown; state=present (default). NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
        },
    },
    ("terraform", "oci/nip_network_firewall_policy_allow_review"): {
        "id": "fad3a57a-3cdf-4568-9a84-cef1ee2f3feb",
        "files": 4,
        "count": 6,
        "exact": {
            "dynamic.tf": [
                (1, "oci_network_firewall_network_firewall_policy_security_rule[dynamic_action]", "OCI Network Firewall Policy action is unresolved. NIP V-251368 applicability and effective policy require review.")
            ],
            "positive.tf": [
                (1, "oci_network_firewall_network_firewall_policy_security_rule[allow_ssh]", "OCI Network Firewall Policy action=allow. NIP V-251368 applicability, complete policy and effective traffic require review."),
                (10, "oci_network_firewall_network_firewall_policy_security_rule[allow_https]", "OCI Network Firewall Policy action=allow. NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
            "unknown.tf": [
                (1, "oci_network_firewall_network_firewall_policy_security_rule[missing_action]", "OCI Network Firewall Policy action is unresolved. NIP V-251368 applicability and effective policy require review."),
                (9, "oci_network_firewall_network_firewall_policy_security_rule[null_action]", "OCI Network Firewall Policy action is unresolved. NIP V-251368 applicability and effective policy require review."),
                (18, "oci_network_firewall_network_firewall_policy_security_rule[unknown_action]", "OCI Network Firewall Policy action is unresolved. NIP V-251368 applicability and effective policy require review."),
            ],
        },
    },
    ("ansible", "oci/nip_network_firewall_policy_allow_review"): {
        "id": "d9fb41fd-c6ca-41ad-bfc7-692159e3abef",
        "files": 4,
        "count": 5,
        "exact": {
            "dynamic.yaml": [
                (9, "name={{Configure dynamic security rules}}.{{oracle.oci.oci_network_firewall_policy}}.security_rules", "OCI Network Firewall Policy security rules are unresolved; task state=present (default). NIP V-251368 applicability and effective policy require review.")
            ],
            "positive.yaml": [
                (9, "name={{Allow policy traffic}}.{{oracle.oci.oci_network_firewall_policy}}.security_rules[0]", "OCI Network Firewall Policy action=allow; task state=present (default). NIP V-251368 applicability, complete policy and effective traffic require review."),
                (17, "name={{Allow second rule with short module name}}.{{oci_network_firewall_policy}}.security_rules[0]", "OCI Network Firewall Policy action=allow; task state=present (default). NIP V-251368 applicability, complete policy and effective traffic require review."),
            ],
            "unknown.yaml": [
                (8, "name={{Unknown action}}.{{oracle.oci.oci_network_firewall_policy}}.security_rules[0]", "OCI Network Firewall Policy rule action is unresolved; task state=present (default). NIP V-251368 applicability and effective policy require review."),
                (14, "name={{Missing action}}.{{oci_network_firewall_policy}}.security_rules[0]", "OCI Network Firewall Policy rule action is unresolved; task state=present (default). NIP V-251368 applicability and effective policy require review."),
            ],
        },
    },
}


def verify_case(technology, query_dir, case):
    runner.QUERY_DIR = query_dir
    report = runner.scan(technology, f"/queries/{technology}/{query_dir}")
    assert report["kics_version"] == "v2.2.3", report["kics_version"]
    assert report["queries_total"] == 1, report
    assert report["queries_failed_to_execute"] == 0, report
    assert report["files_failed_to_scan"] == 0, report
    assert report["files_parsed"] == case["files"], report["files_parsed"]
    assert report["total_counter"] == case["count"], report["total_counter"]
    query = report["queries"][0]
    assert query["query_id"] == case["id"], query
    assert query["severity"] == "INFO", query
    actual = {}
    for item in query["files"]:
        actual.setdefault(Path(item["file_name"]).name, []).append(
            (item["line"], item["search_key"], item["actual_value"])
        )

    if "exact" in case:
        expected = case["exact"]
        assert set(actual) == set(expected), (actual, expected)
        for filename, findings in expected.items():
            assert sorted(actual[filename]) == sorted(findings), (
                filename,
                actual[filename],
                findings,
            )
    else:
        assert {
            filename: len(findings) for filename, findings in actual.items()
        } == case["per_file"], actual
        assert all(
            "NIP V-251368" in finding[2] and "review" in finding[2].lower()
            for findings in actual.values()
            for finding in findings
        ), actual

    extension = "tf" if technology == "terraform" else "yaml"
    expected_file = (
        runner.ROOT / "queries" / technology / query_dir
        / "test/positive_expected_result.json"
    )
    expected_positive = json.loads(expected_file.read_text())
    positive = {
        item[0]
        for item in actual.get(f"positive.{extension}", [])
    }
    assert expected_positive, expected_file
    assert all(
        entry["queryName"] == query["query_name"]
        and entry["severity"] == "INFO"
        and entry["fileName"] == f"positive.{extension}"
        and entry["line"] in positive
        for entry in expected_positive
    ), (expected_positive, positive)
    if query_dir == "aws/nip_network_acl_allow_review" and technology == "terraform":
        inline_expected = json.loads(
            expected_file.with_name("inline_positive_expected_result.json").read_text()
        )
        assert sorted(entry["line"] for entry in inline_expected) == sorted(
            item[0] for item in actual["inline_positive.tf"]
        )
        assert all(
            entry["queryName"] == query["query_name"]
            and entry["severity"] == "INFO"
            and entry["fileName"] == "inline_positive.tf"
            for entry in inline_expected
        ), inline_expected
    print(
        f"NIP V-251368 {technology}/{query_dir}: "
        f"{report['files_parsed']} fixtures, {report['total_counter']} findings"
    )


if __name__ == "__main__":
    for (technology, query_dir), case in CASES.items():
        verify_case(technology, query_dir, case)
