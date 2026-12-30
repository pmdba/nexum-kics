#!/usr/bin/env python3
"""Verify ALB trust-store revocation source review in pinned KICS."""

import importlib.util
import sys
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "boundary_runner", Path(__file__).with_name("test_aws_boundary_protocols.py")
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
runner.QUERY_DIR = "aws/alb_trust_store_revocation_source_review"


def finding(line, name, store, bucket, key, version):
    return (
        line,
        f"aws_lb_trust_store_revocation[{name}]",
        f"Trust store={store}; S3 bucket={bucket}; S3 key={key}; object version={version}. "
        "Contents, DoD approval, listener association and runtime validation require review.",
    )


if __name__ == "__main__":
    runner.run_case("terraform", {
        "id": "b9e8603e-01ba-455c-9e83-28b1e638210e",
        "files": 3,
        "expected": {
            "positive.tf": [finding(1, "source", "declared", "declared", "declared", "latest (default)")],
            "unknown.tf": [
                finding(5, "expressions", "unknown", "unknown", "unknown", "unknown"),
                finding(11, "missing", "not declared", "not declared", "not declared", "latest (default)"),
                finding(12, "nulls", "not declared", "not declared", "not declared", "latest (default)"),
                finding(18, "empty", "unknown", "unknown", "unknown", "unknown"),
                finding(24, "explicit_version", "declared", "declared", "declared", "declared"),
                finding(30, "interpolated", "unknown", "unknown", "unknown", "latest (default)"),
            ],
        },
    }, label="AWS ALB revocation source")
