#!/usr/bin/env python3
"""Verify Azure NSG protocol review using the pinned KICS container."""

import importlib.util
import sys
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "boundary_runner", Path(__file__).with_name("test_aws_boundary_protocols.py")
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
runner.QUERY_DIR = "azure/nsg_all_protocol_review"

TAIL = "Boundary applicability and traffic separation require review."


def tf(line, name, direction, access, protocol):
    return (
        line,
        f"azurerm_network_security_rule[{name}]",
        f"Direction={direction}; access={access}; protocol={protocol}. {TAIL}",
    )


def ansible(line, name, module, suffix, detail):
    return (
        line,
        f"name={{{{{name}}}}}.{{{{{module}}}}}.{suffix}",
        f"{detail}. {TAIL}",
    )


CASES = {
    "terraform": {
        "id": "48d1c32f-637d-4b40-9f5b-b35e522f09d0",
        "files": 3,
        "expected": {
            "positive.tf": [
                tf(1, "wide", "Inbound", "Allow", "all"),
                tf(6, "egress", "Outbound", "Allow", "all"),
            ],
            "unknown.tf": [
                tf(2, "unknown", "unknown", "unknown", "unknown"),
                tf(7, "missing", "unknown", "unknown", "unknown"),
                tf(9, "null", "unknown", "unknown", "unknown"),
            ],
        },
    },
    "ansible": {
        "id": "fde9a2c6-5054-4719-8117-755827a2872d",
        "files": 3,
        "expected": {
            "positive.yaml": [
                ansible(9, "Configure all protocols", "azure.azcollection.azure_rm_securitygroup", "rules[0]",
                        "Direction=Inbound (default); access=Allow (default); protocol=all (default); task state=present"),
                ansible(11, "Configure all protocols", "azure.azcollection.azure_rm_securitygroup", "rules[1]",
                        "Direction=Outbound; access=Allow; protocol=all; task state=present"),
            ],
            "unknown.yaml": [
                ansible(8, "Unresolved fields", "azure_rm_securitygroup", "rules[0]",
                        "Direction=unknown; access=unknown; protocol=unknown; task state={{ desired_state }}"),
                ansible(13, "Unresolved fields", "azure_rm_securitygroup", "rules[1]",
                        "Direction=unknown; access=unknown; protocol=unknown; task state={{ desired_state }}"),
                ansible(19, "Unresolved list", "azure.azcollection.azure_rm_securitygroup", "rules",
                        "Rules=unknown; task state=present"),
            ],
        },
    },
}

if __name__ == "__main__":
    for technology, case in CASES.items():
        runner.run_case(technology, case, label="Azure NSG protocol")
