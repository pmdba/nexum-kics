#!/usr/bin/env python3
"""Verify Google firewall protocol review using the pinned KICS container."""

import importlib.util
import sys
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "boundary_runner", Path(__file__).with_name("test_aws_boundary_protocols.py")
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
runner.QUERY_DIR = "gcp/firewall_all_protocol_review"

TAIL = "Boundary applicability and traffic separation require review."
DEFAULT_DIRECTION = "INGRESS (default)"
DEFAULT_DISABLED = "false (default)"
DEFAULT_STATE = "present (default)"
FQCN = "google.cloud.gcp_compute_firewall"
SHORT = "gcp_compute_firewall"


def tf(line, name, direction=DEFAULT_DIRECTION, allowed="unknown", disabled=DEFAULT_DISABLED):
    return (
        line,
        f"google_compute_firewall[{name}]",
        f"Direction={direction}; allow={allowed}; disabled={disabled}. {TAIL}",
    )


def ansible(line, name, module=SHORT, direction=DEFAULT_DIRECTION,
            allowed="unknown", disabled=DEFAULT_DISABLED, state=DEFAULT_STATE):
    return (
        line,
        f"name={{{{{name}}}}}.{{{{{module}}}}}",
        f"Direction={direction}; allowed={allowed}; disabled={disabled}; state={state}. {TAIL}",
    )


CASES = {
    "terraform": {
        "id": "12a09bf5-dc8e-4e16-ae7e-6b81d7317009",
        "files": 4,
        "expected": {
            "positive.tf": [
                tf(1, "inbound", allowed="all"),
                tf(7, "outbound", "EGRESS", "all", "false"),
            ],
            "unknown.tf": [
                tf(4, "unknown", "unknown", "unknown", "unknown"),
                tf(11, "missing"),
                tf(14, "null", "unknown", "unknown", "unknown"),
                tf(21, "invalid"),
                tf(26, "unknown_allow"),
                tf(29, "null_allow"),
            ],
            "dynamic.tf": [
                tf(2, "dynamic"),
                tf(10, "mixed", allowed="all and unknown"),
                tf(21, "repeated", allowed="all and unknown"),
            ],
        },
    },
    "ansible": {
        "id": "138a05c9-c6e1-4f4d-98be-77b47e68d9c1",
        "files": 4,
        "expected": {
            "positive.yaml": [
                ansible(5, "Allow ingress", FQCN, allowed="all"),
                ansible(9, "Allow egress", direction="EGRESS", allowed="all", disabled="false", state="present"),
            ],
            "unknown.yaml": [
                ansible(5, "Unknown fields", direction="unknown", disabled="unknown", state="unknown"),
                ansible(12, "Null fields", direction="unknown", disabled="unknown", state="unknown"),
                ansible(19, "Missing protocol", FQCN),
                ansible(23, "Unknown list"),
                ansible(26, "Null list"),
                ansible(29, "Invalid direction and task state", direction="unknown", allowed="all", disabled="unknown", state="unknown"),
            ],
            "mixed.yaml": [
                ansible(5, "Mixed rules", FQCN, allowed="all and unknown"),
                ansible(10, "Mixed list", allowed="all and unknown"),
                ansible(15, "Specific and unknown"),
            ],
        },
    },
}

if __name__ == "__main__":
    for technology, case in CASES.items():
        runner.run_case(technology, case, label="Google firewall protocol")
