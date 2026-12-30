#!/usr/bin/env python3
"""Verify OCI NSG protocol review using the pinned KICS container."""

import importlib.util
import sys
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "boundary_runner", Path(__file__).with_name("test_aws_boundary_protocols.py")
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
runner.QUERY_DIR = "oci/nsg_all_protocol_review"
TAIL = "Boundary applicability and traffic separation require review."
FQCN = "oracle.oci.oci_network_security_group_security_rule_actions"
SHORT = "oci_network_security_group_security_rule_actions"


def tf(line, name, direction, protocol):
    return (
        line,
        f"oci_core_network_security_group_security_rule[{name}]",
        f"Direction={direction}; protocol={protocol}. {TAIL}",
    )


def ansible(line, name, module, suffix, detail):
    return (
        line,
        f"name={{{{{name}}}}}.{{{{{module}}}}}.{suffix}",
        f"{detail}. {TAIL}",
    )


CASES = {
    "terraform": {
        "id": "30f751a7-645e-49d5-9318-9d83df274e54",
        "files": 3,
        "expected": {
            "positive.tf": [
                tf(1, "inbound", "INGRESS", "all"),
                tf(5, "outbound", "EGRESS", "all"),
            ],
            "unknown.tf": [
                tf(2, "unknown", "unknown", "unknown"),
                tf(6, "missing", "unknown", "unknown"),
                tf(8, "null", "unknown", "unknown"),
                tf(12, "invalid", "INGRESS", "unknown"),
            ],
        },
    },
    "ansible": {
        "id": "be9eeb61-75d8-421a-b857-09214ecac40a",
        "files": 3,
        "expected": {
            "positive.yaml": [
                ansible(8, "Add rules", FQCN, "security_rules[0]", "Direction=INGRESS; protocol=all; action=add"),
                ansible(10, "Add rules", FQCN, "security_rules[1]", "Direction=EGRESS; protocol=all; action=add"),
            ],
            "unknown.yaml": [
                ansible(8, "Unresolved fields", SHORT, "security_rules[0]", "Direction=unknown; protocol=unknown; action=unknown"),
                ansible(10, "Unresolved fields", SHORT, "security_rules[1]", "Direction=unknown; protocol=unknown; action=unknown"),
                ansible(13, "Unresolved list", FQCN, "security_rules", "Rules=unknown; action=update"),
                ansible(17, "Missing list", SHORT, "security_rules", "Rules=unknown; action=add"),
            ],
        },
    },
}

if __name__ == "__main__":
    for technology, case in CASES.items():
        runner.run_case(technology, case, label="OCI NSG protocol")
