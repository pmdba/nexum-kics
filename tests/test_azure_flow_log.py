#!/usr/bin/env python3
"""Verify Azure flow-log review using the pinned KICS container."""

import importlib.util
import sys
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "boundary_runner", Path(__file__).with_name("test_aws_boundary_protocols.py")
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
runner.QUERY_DIR = "azure/flow_log_enabled_review"


def finding(line, name, status):
    return (
        line,
        f"azurerm_network_watcher_flow_log[{name}]",
        f"Flow logging={status}; target and direction require review. "
        "Continuous monitoring and protection are not established.",
    )


if __name__ == "__main__":
    runner.run_case("terraform", {
        "id": "fd738131-1af9-41b6-9a18-419cce20244c",
        "files": 3,
        "expected": {
            "positive.tf": [finding(1, "disabled", "disabled")],
            "unknown.tf": [
                finding(2, "unknown", "unknown"),
                finding(5, "missing", "unknown"),
                finding(7, "null", "unknown"),
            ],
        },
    }, label="Azure flow log")
