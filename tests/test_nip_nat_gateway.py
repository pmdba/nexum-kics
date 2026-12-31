#!/usr/bin/env python3
"""Verify cross-cloud NAT declaration review with pinned KICS."""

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

QUERY_DIR = "common/nip_nat_gateway_review"
T_ID = "a8049a69-5a56-41cb-be3a-6e44443c297b"
A_ID = "58cc199f-089d-4df2-9d7a-fc0322b256cf"
SUFFIX = "NIP V-251360 SIPRNet applicability, exceptions and effective deployment require review."


def terraform_expected(filename, line, resource_type, name, expansion="not declared"):
    return (
        filename, line, f"{resource_type}[{name}]",
        f"NAT gateway declaration; count/for_each={expansion}. {SUFFIX}",
    )


def ansible_expected(filename, line, name, module, state="present (default)", loop="not declared"):
    return (
        filename, line, f"name={{{{{name}}}}}.{{{{{module}}}}}",
        f"NAT gateway task; state={state}; loop={loop}. {SUFFIX}",
    )


T_EXPECTED = [
    terraform_expected("positive.tf", 1, "aws_nat_gateway", "aws"),
    terraform_expected("positive.tf", 5, "azurerm_nat_gateway", "azure"),
    terraform_expected("positive.tf", 11, "google_compute_router_nat", "google"),
    terraform_expected("positive.tf", 16, "oci_core_nat_gateway", "oci"),
    terraform_expected("unknown.tf", 1, "aws_nat_gateway", "unknown", "declared (instances unknown)"),
    terraform_expected("unknown.tf", 7, "oci_core_nat_gateway", "unknown"),
    terraform_expected("dynamic.tf", 1, "google_compute_router_nat", "dynamic", "declared (instances unknown)"),
    terraform_expected("dynamic.tf", 7, "aws_nat_gateway", "counted", "declared (instances unknown)"),
]
A_EXPECTED = [
    ansible_expected("positive.yaml", 6, "AWS NAT", "amazon.aws.ec2_vpc_nat_gateway"),
    ansible_expected("positive.yaml", 9, "Azure NAT", "azure.azcollection.azure_rm_natgateway", "present"),
    ansible_expected("positive.yaml", 14, "OCI NAT", "oracle.oci.oci_network_nat_gateway"),
    ansible_expected("positive.yaml", 18, "AWS short alias", "ec2_vpc_nat_gateway"),
    ansible_expected("positive.yaml", 21, "Azure short alias", "azure_rm_natgateway"),
    ansible_expected("positive.yaml", 25, "OCI short alias", "oci_network_nat_gateway"),
    ansible_expected("unknown.yaml", 6, "Unknown state", "azure_rm_natgateway", "unknown"),
    ansible_expected("unknown.yaml", 10, "Null state", "oci_network_nat_gateway", "unknown"),
    ansible_expected("unknown.yaml", 14, "Unknown arguments", "ec2_vpc_nat_gateway", "unknown"),
    ansible_expected("unknown.yaml", 16, "Null arguments", "azure_rm_natgateway", "unknown"),
    ansible_expected("dynamic.yaml", 6, "Loop gateways", "oracle.oci.oci_network_nat_gateway", loop="declared"),
]


def main():
    runner.QUERY_DIR = QUERY_DIR
    for technology, query_id, expected in (
        ("terraform", T_ID, T_EXPECTED), ("ansible", A_ID, A_EXPECTED),
    ):
        report = runner.scan(technology, f"/queries/{technology}/{QUERY_DIR}")
        assert report["kics_version"] == "v2.2.3"
        assert report["queries_total"] == 1
        assert report["queries_failed_to_execute"] == report["files_failed_to_scan"] == 0
        assert report["files_parsed"] == 4
        assert report["total_counter"] == len(expected)
        query = report["queries"][0]
        assert query["query_id"] == query_id and query["severity"] == "INFO"
        actual = [
            (Path(f["file_name"]).name, f["line"], f["search_key"], f["actual_value"])
            for f in query["files"]
        ]
        assert sorted(actual) == sorted(expected), (technology, actual)
        fixture = runner.ROOT / "queries" / technology / QUERY_DIR / "test/positive_expected_result.json"
        assert json.loads(fixture.read_text()) == [
            {"queryName": query["query_name"], "severity": "INFO", "line": line, "fileName": filename}
            for filename, line, _, _ in expected if filename.startswith("positive.")
        ]
        print(f"NIP V-251360 {technology}: {report['files_parsed']} fixtures, {report['total_counter']} findings")


if __name__ == "__main__":
    main()
