#!/usr/bin/env python3
"""Verify cross-cloud default-route reviews with pinned KICS."""

import importlib.util
import sys
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "boundary_runner", Path(__file__).with_name("test_aws_boundary_protocols.py")
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

TAIL = "Application scope, effective routing and CAP/VDSS traversal require review."
CASES = {
    ("terraform", "azure/default_internet_route_review"): {
        "id": "fbfd5bb0-77b7-42c1-961e-939288eeffdd",
        "files": 3,
        "expected": {
            "positive.tf": [
                (1, "azurerm_route[ipv4]", f"Internet next hop=declared; destination=default IPv4. {TAIL}"),
                (5, "azurerm_route[ipv6]", f"Internet next hop=declared; destination=default IPv6. {TAIL}"),
            ],
            "unknown.tf": [
                (2, "azurerm_route[unknown]", f"Internet next hop=declared; destination=unknown. {TAIL}"),
                (6, "azurerm_route[missing]", f"Internet next hop=declared; destination=unknown. {TAIL}"),
                (9, "azurerm_route[invalid]", f"Internet next hop=declared; destination=unknown. {TAIL}"),
            ],
        },
    },
    ("ansible", "azure/default_internet_route_review"): {
        "id": "a9ef1552-7f11-4cfb-8290-75a7e00507da",
        "files": 3,
        "expected": {
            "positive.yaml": [
                (5, "name={{Internet default}}.{{azure.azcollection.azure_rm_route}}",
                 f"Internet next hop=declared; destination=default IPv4; state=present (default). {TAIL}"),
                (9, "name={{IPv6 default}}.{{azure_rm_route}}",
                 f"Internet next hop=declared; destination=default IPv6; state=present (default). {TAIL}"),
            ],
            "unknown.yaml": [
                (5, "name={{Unknown destination}}.{{azure_rm_route}}",
                 f"Internet next hop=declared; destination=unknown; state=unknown. {TAIL}"),
                (10, "name={{Missing destination}}.{{azure_rm_route}}",
                 f"Internet next hop=declared; destination=unknown; state=present (default). {TAIL}"),
                (13, "name={{Null destination}}.{{azure_rm_route}}",
                 f"Internet next hop=declared; destination=unknown; state=present (default). {TAIL}"),
            ],
        },
    },
    ("terraform", "gcp/default_internet_route_review"): {
        "id": "692acdc7-1c35-4ba6-8371-9bd5f7c93990",
        "files": 3,
        "expected": {
            "positive.tf": [
                (1, "google_compute_route[default]",
                 f"Internet gateway=declared; destination=default IPv4. {TAIL}"),
            ],
            "unknown.tf": [
                (3, "google_compute_route[unknown_gateway]",
                 f"Internet gateway=unknown; destination=default IPv4. {TAIL}"),
                (7, "google_compute_route[unknown_destination]",
                 f"Internet gateway=declared; destination=unknown. {TAIL}"),
                (11, "google_compute_route[invalid_destination]",
                 f"Internet gateway=declared; destination=unknown. {TAIL}"),
            ],
        },
    },
    ("ansible", "gcp/default_internet_route_review"): {
        "id": "fc2b0d1e-4dcf-48ae-8609-3c83c0834668",
        "files": 3,
        "expected": {
            "positive.yaml": [
                (5, "name={{Internet default}}.{{google.cloud.gcp_compute_route}}",
                 f"Internet gateway=declared; destination=default IPv4; state=present (default). {TAIL}"),
            ],
            "unknown.yaml": [
                (5, "name={{Unknown gateway}}.{{gcp_compute_route}}",
                 f"Internet gateway=unknown; destination=default IPv4; state=present (default). {TAIL}"),
                (9, "name={{Unknown destination}}.{{gcp_compute_route}}",
                 f"Internet gateway=declared; destination=unknown; state=present (default). {TAIL}"),
                (13, "name={{Missing gateway}}.{{gcp_compute_route}}",
                 f"Internet gateway=unknown; destination=default IPv4; state=present (default). {TAIL}"),
            ],
        },
    },
    ("terraform", "oci/default_internet_route_review"): {
        "id": "495c33a7-6a13-4330-b55d-2b4576cc4a5b",
        "files": 3,
        "expected": {
            "positive.tf": [
                (1, "oci_core_route_table[default].route_rules[0]",
                 f"Internet gateway=internet gateway reference; destination=default IPv4. {TAIL}"),
                (8, "oci_core_route_table[ipv6].route_rules[0]",
                 f"Internet gateway=internet gateway OCID; destination=default IPv6. {TAIL}"),
            ],
            "unknown.tf": [
                (3, "oci_core_route_table[unknown_prefix].route_rules[0]",
                 f"Internet gateway=internet gateway reference; destination=unknown. {TAIL}"),
                (10, "oci_core_route_table[unknown_target].route_rules[0]",
                 f"Internet gateway=unknown; destination=default IPv4. {TAIL}"),
                (17, "oci_core_route_table[missing].route_rules[0]",
                 f"Internet gateway=internet gateway reference; destination=unknown. {TAIL}"),
                (22, "oci_core_route_table[conflicting_destination].route_rules[0]",
                 f"Internet gateway=internet gateway reference; destination=unknown. {TAIL}"),
            ],
        },
    },
    ("ansible", "oci/default_internet_route_review"): {
        "id": "76935d89-b20b-4109-a44f-bf5eef183d60",
        "files": 3,
        "expected": {
            "positive.yaml": [
                (7, "name={{Configure internet route}}.{{oracle.oci.oci_network_route_table}}.route_rules[0]",
                 f"Internet gateway=internet gateway OCID; destination=default IPv4; state=present (default). {TAIL}"),
                (10, "name={{Configure internet route}}.{{oracle.oci.oci_network_route_table}}.route_rules[1]",
                 f"Internet gateway=internet gateway OCID; destination=default IPv6; state=present (default). {TAIL}"),
            ],
            "unknown.yaml": [
                (7, "name={{Unknown destination}}.{{oci_network_route_table}}.route_rules[0]",
                 f"Internet gateway=internet gateway OCID; destination=unknown; state=present (default). {TAIL}"),
                (13, "name={{Unknown target}}.{{oci_network_route_table}}.route_rules[0]",
                 f"Internet gateway=unknown; destination=default IPv4; state=present (default). {TAIL}"),
                (19, "name={{Missing destination}}.{{oci_network_route_table}}.route_rules[0]",
                 f"Internet gateway=internet gateway OCID; destination=unknown; state=present (default). {TAIL}"),
            ],
        },
    },
}


if __name__ == "__main__":
    for (technology, query_dir), case in CASES.items():
        runner.QUERY_DIR = query_dir
        runner.run_case(technology, case, label=f"Default route {query_dir}")
