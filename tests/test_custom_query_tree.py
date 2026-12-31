#!/usr/bin/env python3
"""Scan both full custom KICS query trees and validate their JSON reports."""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
from test_nip_dpi_profile import EXPECTED as DPI_EXPECTED, QUERY_ID as DPI_QUERY_ID
from test_nip_intrusion_inspection import (
    A_EXPECTED as OCI_A_EXPECTED,
    T_EXPECTED as OCI_T_EXPECTED,
)
from test_nip_nat_gateway import (
    A_EXPECTED as NAT_A_EXPECTED,
    A_ID as NAT_A_ID,
    T_EXPECTED as NAT_T_EXPECTED,
    T_ID as NAT_T_ID,
)
from test_ndm_pre_access_banner import (
    ANSIBLE_ID as NDM_A_ID,
    EXPECTED as NDM_EXPECTED,
    TF_ID as NDM_T_ID,
)
from test_ndm_user_authorization import (
    ANSIBLE_ID as NDM_USER_A_ID,
    EXPECTED as NDM_USER_EXPECTED,
    TF_ID as NDM_USER_T_ID,
)
from test_ndm_ntp_configuration import (
    ANSIBLE_ID as NDM_NTP_A_ID,
    EXPECTED as NDM_NTP_EXPECTED,
    TF_ID as NDM_NTP_T_ID,
)
from test_ndm_remote_log_destinations import (
    ANSIBLE_ID as NDM_LOG_A_ID,
    EXPECTED as NDM_LOG_EXPECTED,
    TF_ID as NDM_LOG_T_ID,
)
from test_ndm_snmp_hmac import (
    ANSIBLE_ID as NDM_SNMP_A_ID,
    EXPECTED as NDM_SNMP_EXPECTED,
    TF_ID as NDM_SNMP_T_ID,
)
from test_ndm_aaa_authentication import (
    ANSIBLE_ID as NDM_AAA_A_ID,
    EXPECTED as NDM_AAA_EXPECTED,
    TF_ID as NDM_AAA_T_ID,
)
from test_ndm_invalid_logon_lockout import (
    EXPECTED as NDM_LOCKOUT_EXPECTED,
    TF_ID as NDM_LOCKOUT_T_ID,
)

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
TREE_COUNTS = {"Terraform": (321, 42), "Ansible": (169, 28)}
NDM_QUERY_EXPECTED = {
    "Terraform": {
        NDM_T_ID: NDM_EXPECTED["terraform"],
        NDM_USER_T_ID: NDM_USER_EXPECTED["terraform"],
        NDM_NTP_T_ID: NDM_NTP_EXPECTED["terraform"],
        NDM_LOG_T_ID: NDM_LOG_EXPECTED["terraform"],
        NDM_SNMP_T_ID: NDM_SNMP_EXPECTED["terraform"],
        NDM_AAA_T_ID: NDM_AAA_EXPECTED["terraform"],
        NDM_LOCKOUT_T_ID: NDM_LOCKOUT_EXPECTED,
    },
    "Ansible": {
        NDM_A_ID: NDM_EXPECTED["ansible"],
        NDM_USER_A_ID: NDM_USER_EXPECTED["ansible"],
        NDM_NTP_A_ID: NDM_NTP_EXPECTED["ansible"],
        NDM_LOG_A_ID: NDM_LOG_EXPECTED["ansible"],
        NDM_SNMP_A_ID: NDM_SNMP_EXPECTED["ansible"],
        NDM_AAA_A_ID: NDM_AAA_EXPECTED["ansible"],
    },
}
NIP_QUERY_IDS = {
    "Terraform": {
        NAT_T_ID,
        "40326601-4aab-4830-88fe-277248f7525c",
        "6af11c6b-1253-4edc-94f8-7853e1833a4d",
        "1da21873-21c7-40c8-8456-cde917425338",
        "a26c6294-4041-49a9-8c7d-2a779de17aec",
        "b81608cb-e442-4968-9a67-1d05bb0be632",
        "ba0b0cae-fd62-44a7-be0d-eebd2b7bba10",
        "2f4efc25-3e7b-4afc-85a3-01536f5c2754",
        "1ab7db9c-a324-4bca-999b-efec5f3ce103",
        "defd3257-500d-450d-acdd-cd7823cccb12",
        "535fb5a7-30d1-49bc-9946-a43881895f7d",
        "fad3a57a-3cdf-4568-9a84-cef1ee2f3feb",
        "c641571b-9cb2-4686-b3d2-9d72d0e86b66",
        "1c155001-eb9b-4633-81bc-6bd410b4cad2",
        "e806f054-0f68-4ad8-83e8-a3b4f20f04d9",
        "fbfd5bb0-77b7-42c1-961e-939288eeffdd",
        "692acdc7-1c35-4ba6-8371-9bd5f7c93990",
        "495c33a7-6a13-4330-b55d-2b4576cc4a5b",
    },
    "Ansible": {
        NAT_A_ID,
        "a7e625f5-4ea0-44a7-b734-296123755ed0",
        "21a6ad54-3e49-4e90-8ca7-83dd3194e4ce",
        "323e5c69-8642-4667-88ff-9a02a93f04fd",
        "1f988df6-c892-44ec-996d-a519145f1a7c",
        "347527cc-0251-4c5b-b021-c20379534525",
        "9c864b57-6079-440f-ac5f-9bd831b70221",
        "107798cc-fd9e-44f0-bf9a-3b03c5105e85",
        "ecfd65af-7424-4d3f-8d72-66ccd78f9ade",
        "d9fb41fd-c6ca-41ad-bfc7-692159e3abef",
        "45552ebc-60e8-485e-802d-554b673bb959",
        "a9ef1552-7f11-4cfb-8290-75a7e00507da",
        "fc2b0d1e-4dcf-48ae-8609-3c83c0834668",
        "76935d89-b20b-4109-a44f-bf5eef183d60",
    },
}


def scan(platform, output_dir):
    output = output_dir / platform.lower()
    output.mkdir(parents=True, exist_ok=True)
    command = [
        "docker", "run", "--rm", "--network", "none",
        "-e", "DISABLE_CRASH_REPORT=0",
        "-v", f"{ROOT / 'queries'}:/queries:ro",
        "-v", f"{output}:/output",
        IMAGE, "scan",
        "-p", f"/queries/{platform.lower()}",
        "-q", "/queries",
        "-t", platform,
        "-o", "/output",
        "--report-formats", "json",
        "--disable-secrets",
        "--ignore-on-exit", "results",
        "--no-progress",
        "--ci",
    ]
    completed = subprocess.run(command, capture_output=True, text=True)
    report_path = output / "results.json"
    if not report_path.is_file():
        raise RuntimeError(
            f"{platform} KICS did not produce its report "
            f"(exit {completed.returncode}):\n{completed.stdout}\n{completed.stderr}"
        )
    report = json.loads(report_path.read_text())
    if completed.returncode:
        raise RuntimeError(
            f"{platform} KICS failed (exit {completed.returncode}):\n"
            f"{completed.stdout}\n{completed.stderr}\nReport: {report}"
        )

    assert report["kics_version"] == "v2.2.3", report["kics_version"]
    expected_files, expected_queries = TREE_COUNTS[platform]
    assert report["queries_total"] == expected_queries, report
    assert report["queries_failed_to_execute"] == 0, report
    assert report["files_failed_to_scan"] == 0, report
    assert report["files_parsed"] == expected_files, report
    assert report["total_counter"] == sum(
        len(query["files"]) for query in report["queries"]
    ), report
    query_ids = [query["query_id"] for query in report["queries"]]
    assert len(query_ids) == len(set(query_ids)), query_ids
    assert NIP_QUERY_IDS[platform].issubset(query_ids), (
        platform,
        NIP_QUERY_IDS[platform] - set(query_ids),
    )
    assert set(NDM_QUERY_EXPECTED[platform]).issubset(query_ids), (
        platform,
        set(NDM_QUERY_EXPECTED[platform]) - set(query_ids),
    )
    if platform == "Terraform":
        query = next(query for query in report["queries"] if query["query_id"] == DPI_QUERY_ID)
        actual = [
            (Path(item["file_name"]).name, item["line"], item["search_key"], item["actual_value"])
            for item in query["files"]
            if "/gcp/nip_dpi_profile_review/test/" in item["file_name"].replace("\\", "/")
        ]
        assert query["severity"] == "INFO"
        assert sorted(actual) == sorted(DPI_EXPECTED), actual
    nat_id, expected = (
        (NAT_T_ID, NAT_T_EXPECTED) if platform == "Terraform"
        else (NAT_A_ID, NAT_A_EXPECTED)
    )
    query = next(query for query in report["queries"] if query["query_id"] == nat_id)
    actual = [
        (Path(item["file_name"]).name, item["line"], item["search_key"], item["actual_value"])
        for item in query["files"]
        if "/common/nip_nat_gateway_review/test/" in item["file_name"].replace("\\", "/")
    ]
    assert query["severity"] == "INFO"
    assert sorted(actual) == sorted(expected), actual
    oci_id, oci_expected = (
        ("6af11c6b-1253-4edc-94f8-7853e1833a4d", OCI_T_EXPECTED)
        if platform == "Terraform"
        else ("a7e625f5-4ea0-44a7-b734-296123755ed0", OCI_A_EXPECTED)
    )
    query = next(query for query in report["queries"] if query["query_id"] == oci_id)
    actual = [
        (Path(item["file_name"]).name, item["line"], item["search_key"], item["actual_value"])
        for item in query["files"]
        if "/oci/nip_intrusion_inspection_review/test/" in item["file_name"].replace("\\", "/")
    ]
    assert query["severity"] == "INFO"
    assert sorted(actual) == sorted(oci_expected), actual
    for ndm_id, ndm_expected in NDM_QUERY_EXPECTED[platform].items():
        ndm_query = next(
            query for query in report["queries"] if query["query_id"] == ndm_id
        )
        ndm_actual = [
            (
                Path(item["file_name"]).name,
                item["line"],
                item["search_key"],
                item["actual_value"],
            )
            for item in ndm_query["files"]
            if "/cisco/ndm_" in item["file_name"].replace("\\", "/")
            and "/test/" in item["file_name"].replace("\\", "/")
        ]
        assert ndm_query["severity"] == "INFO"
        assert sorted(ndm_actual) == sorted(ndm_expected), ndm_actual
    print(
        f"{platform}: {report['files_parsed']} files, "
        f"{report['queries_total']} custom queries, "
        f"{report['total_counter']} informational findings; "
        f"report={report_path}"
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="Keep JSON reports in this directory (used by CI artifact upload).",
    )
    args = parser.parse_args()
    if args.output_dir:
        output_dir = args.output_dir.resolve()
        output_dir.mkdir(parents=True, exist_ok=True)
        for platform in ("Terraform", "Ansible"):
            scan(platform, output_dir)
    else:
        with tempfile.TemporaryDirectory(prefix="kics-custom-tree-") as temp:
            for platform in ("Terraform", "Ansible"):
                scan(platform, Path(temp))


if __name__ == "__main__":
    main()
