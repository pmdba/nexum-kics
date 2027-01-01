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
from test_rhel9_service_declaration_review import (
    EXPECTED as RHEL9_EXPECTED,
    FILE_SUFFIX as RHEL9_FILE_SUFFIX,
    QUERY_ID as RHEL9_QUERY_ID,
    SUFFIX as RHEL9_SERVICE_SUFFIX,
)
from test_rhel9_package_declaration_review import (
    EXPECTED as RHEL9_PACKAGE_EXPECTED,
    QUERY_ID as RHEL9_PACKAGE_QUERY_ID,
    SUFFIX as RHEL9_PACKAGE_SUFFIX,
)
from test_rhel9_sysctl_declaration_review import (
    EXPECTED as RHEL9_SYSCTL_EXPECTED,
    QUERY_ID as RHEL9_SYSCTL_QUERY_ID,
    SUFFIX as RHEL9_SYSCTL_SUFFIX,
)
from test_rhel9_mount_declaration_review import (
    EXPECTED as RHEL9_MOUNT_EXPECTED,
    QUERY_ID as RHEL9_MOUNT_QUERY_ID,
    SUFFIX as RHEL9_MOUNT_SUFFIX,
)
from test_rhel9_ssh_declaration_review import (
    EXPECTED as RHEL9_SSH_EXPECTED,
    QUERY_ID as RHEL9_SSH_QUERY_ID,
    SUFFIX as RHEL9_SSH_SUFFIX,
)
from test_rhel9_account_policy_declaration_review import (
    EXPECTED as RHEL9_ACCOUNT_POLICY_EXPECTED,
    QUERY_ID as RHEL9_ACCOUNT_POLICY_QUERY_ID,
    SUFFIX as RHEL9_ACCOUNT_POLICY_SUFFIX,
)
from test_rhel9_ssh_file_metadata_review import (
    EXPECTED as RHEL9_SSH_FILE_EXPECTED,
    SSH_DECLARATION_FIXTURE_EXPECTED as RHEL9_SSH_FILE_CROSS_EXPECTED,
    QUERY_ID as RHEL9_SSH_FILE_QUERY_ID,
    SUFFIX as RHEL9_SSH_FILE_SUFFIX,
)
from test_rhel9_systemd_ctrl_alt_del_declaration_review import (
    EXPECTED as RHEL9_SYSTEMD_EXPECTED,
    INI_SUFFIX as RHEL9_SYSTEMD_INI_SUFFIX,
    QUERY_ID as RHEL9_SYSTEMD_QUERY_ID,
    TEXT_SUFFIX as RHEL9_SYSTEMD_TEXT_SUFFIX,
)
from test_rhel9_login_banner_content_review import (
    EXPECTED as RHEL9_BANNER_EXPECTED,
    QUERY_ID as RHEL9_BANNER_QUERY_ID,
    SUFFIX as RHEL9_BANNER_SUFFIX,
)
from test_rhel9_default_target_symlink_review import (
    EXPECTED as RHEL9_DEFAULT_TARGET_EXPECTED,
    QUERY_ID as RHEL9_DEFAULT_TARGET_QUERY_ID,
    SUFFIX as RHEL9_DEFAULT_TARGET_SUFFIX,
)
from test_rhel9_kernel_boot_argument_review import (
    EXPECTED as RHEL9_KERNEL_EXPECTED,
    FILE_SUFFIX as RHEL9_KERNEL_FILE_SUFFIX,
    QUERY_ID as RHEL9_KERNEL_QUERY_ID,
    ROLE_SUFFIX as RHEL9_KERNEL_ROLE_SUFFIX,
)
from test_rhel9_package_update_intent_review import (
    EXPECTED as RHEL9_PACKAGE_UPDATE_EXPECTED,
    QUERY_ID as RHEL9_PACKAGE_UPDATE_QUERY_ID,
    SEARCH_KEY as RHEL9_PACKAGE_UPDATE_SEARCH_KEY,
    SUFFIX as RHEL9_PACKAGE_UPDATE_SUFFIX,
)
from test_rhel9_kernel_module_disable_review import (
    CONTROL as RHEL9_KERNEL_MODULE_CONTROL,
    EXPECTED as RHEL9_KERNEL_MODULE_EXPECTED,
    QUERY_ID as RHEL9_KERNEL_MODULE_QUERY_ID,
)
from test_kubernetes_stig import EXPECTED as KUBERNETES_STIG_EXPECTED

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
TREE_COUNTS = {"Terraform": (366, 59), "Ansible": (246, 60)}
DATABASE_QUERY_IDS = {
    "Terraform": {
        "cb27a23b-c1d9-4288-9952-e8849fd91936",
        "1cdf47ba-d899-4833-94c5-8c63da1bbbd2",
        "fdcb75d6-2f10-5d28-b4b3-1f3afb21f954",
        "04374635-57ce-50e6-8de3-ffcd0dfe52c2",
        "1b0157e9-a7cb-58bd-a751-33309801f89f",
        "d9e848b3-a5cc-5b9f-b927-da162192ceee",
        "8b060588-e2da-57fb-bce1-89d330f848d6",
        "b07cd136-6b36-555c-881b-92f9626c5bbe",
        "52d542b3-2a60-5607-821a-00159a0d2396",
        "52932f76-4828-55b7-9d40-0dfa96811825",
    },
    "Ansible": {
        "a972c46b-50a9-4bb7-a8e0-b4bad33cd88b",
        "5c52e979-7c0d-4511-a8a1-93f84f888f4f",
        "cdf9ec7f-50a9-478d-b7a3-3ead3d8ffce0",
        "0f6a234c-d5f9-531e-9fe0-92b881bf3a08",
        "1a1820aa-c5f6-5f38-b0ad-2da19e3e9600",
        "1634ca5b-488a-5bb0-9eac-681eef650c2f",
        "61a104a8-33f9-540d-ba73-8f64bda884e1",
        "93d03b61-b14a-5c89-8099-27b3d5459223",
        "b36d8e0b-d31b-591e-9b54-06266753a33e",
        "6ddb3978-4c76-5d41-8a5c-2d63a87db81f",
        "92991306-9113-5d0f-97e4-dc729797f0e4",
    },
}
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
RHEL9_QUERY_EXPECTED = {
    "Terraform": {},
    "Ansible": {RHEL9_QUERY_ID: RHEL9_EXPECTED},
}
RHEL9_PACKAGE_QUERY_EXPECTED = {
    "Terraform": {},
    "Ansible": {RHEL9_PACKAGE_QUERY_ID: RHEL9_PACKAGE_EXPECTED},
}
RHEL9_SYSCTL_QUERY_EXPECTED = {
    "Terraform": {},
    "Ansible": {RHEL9_SYSCTL_QUERY_ID: RHEL9_SYSCTL_EXPECTED},
}
RHEL9_MOUNT_QUERY_EXPECTED = {
    "Terraform": {},
    "Ansible": {RHEL9_MOUNT_QUERY_ID: RHEL9_MOUNT_EXPECTED},
}
RHEL9_SSH_QUERY_EXPECTED = {
    "Terraform": {},
    "Ansible": {RHEL9_SSH_QUERY_ID: RHEL9_SSH_EXPECTED},
}
RHEL9_ACCOUNT_POLICY_QUERY_EXPECTED = {
    "Terraform": {},
    "Ansible": {RHEL9_ACCOUNT_POLICY_QUERY_ID: RHEL9_ACCOUNT_POLICY_EXPECTED},
}
RHEL9_SSH_FILE_QUERY_EXPECTED = {
    "Terraform": {},
    "Ansible": {RHEL9_SSH_FILE_QUERY_ID: RHEL9_SSH_FILE_EXPECTED},
}
RHEL9_SYSTEMD_QUERY_EXPECTED = {
    "Terraform": {},
    "Ansible": {RHEL9_SYSTEMD_QUERY_ID: RHEL9_SYSTEMD_EXPECTED},
}
RHEL9_BANNER_QUERY_EXPECTED = {
    "Terraform": {},
    "Ansible": {RHEL9_BANNER_QUERY_ID: RHEL9_BANNER_EXPECTED},
}
RHEL9_DEFAULT_TARGET_QUERY_EXPECTED = {
    "Terraform": {},
    "Ansible": {RHEL9_DEFAULT_TARGET_QUERY_ID: RHEL9_DEFAULT_TARGET_EXPECTED},
}
RHEL9_KERNEL_QUERY_EXPECTED = {
    "Terraform": {},
    "Ansible": {RHEL9_KERNEL_QUERY_ID: RHEL9_KERNEL_EXPECTED},
}
RHEL9_PACKAGE_UPDATE_QUERY_EXPECTED = {
    "Terraform": {},
    "Ansible": {RHEL9_PACKAGE_UPDATE_QUERY_ID: RHEL9_PACKAGE_UPDATE_EXPECTED},
}
RHEL9_KERNEL_MODULE_QUERY_EXPECTED = {
    "Terraform": {},
    "Ansible": {RHEL9_KERNEL_MODULE_QUERY_ID: RHEL9_KERNEL_MODULE_EXPECTED},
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
    assert DATABASE_QUERY_IDS[platform].issubset(query_ids), (
        platform,
        DATABASE_QUERY_IDS[platform] - set(query_ids),
    )
    expected_kubernetes_ids = set(KUBERNETES_STIG_EXPECTED[platform])
    assert expected_kubernetes_ids.issubset(query_ids), (
        platform,
        expected_kubernetes_ids - set(query_ids),
    )
    assert NIP_QUERY_IDS[platform].issubset(query_ids), (
        platform,
        NIP_QUERY_IDS[platform] - set(query_ids),
    )
    assert set(NDM_QUERY_EXPECTED[platform]).issubset(query_ids), (
        platform,
        set(NDM_QUERY_EXPECTED[platform]) - set(query_ids),
    )
    assert set(RHEL9_QUERY_EXPECTED[platform]).issubset(query_ids), (
        platform,
        set(RHEL9_QUERY_EXPECTED[platform]) - set(query_ids),
    )
    assert set(RHEL9_PACKAGE_QUERY_EXPECTED[platform]).issubset(query_ids), (
        platform,
        set(RHEL9_PACKAGE_QUERY_EXPECTED[platform]) - set(query_ids),
    )
    assert set(RHEL9_SYSCTL_QUERY_EXPECTED[platform]).issubset(query_ids), (
        platform,
        set(RHEL9_SYSCTL_QUERY_EXPECTED[platform]) - set(query_ids),
    )
    assert set(RHEL9_MOUNT_QUERY_EXPECTED[platform]).issubset(query_ids), (
        platform,
        set(RHEL9_MOUNT_QUERY_EXPECTED[platform]) - set(query_ids),
    )
    assert set(RHEL9_SSH_QUERY_EXPECTED[platform]).issubset(query_ids), (
        platform,
        set(RHEL9_SSH_QUERY_EXPECTED[platform]) - set(query_ids),
    )
    assert set(RHEL9_ACCOUNT_POLICY_QUERY_EXPECTED[platform]).issubset(query_ids), (
        platform,
        set(RHEL9_ACCOUNT_POLICY_QUERY_EXPECTED[platform]) - set(query_ids),
    )
    assert set(RHEL9_SSH_FILE_QUERY_EXPECTED[platform]).issubset(query_ids), (
        platform,
        set(RHEL9_SSH_FILE_QUERY_EXPECTED[platform]) - set(query_ids),
    )
    assert set(RHEL9_SYSTEMD_QUERY_EXPECTED[platform]).issubset(query_ids), (
        platform,
        set(RHEL9_SYSTEMD_QUERY_EXPECTED[platform]) - set(query_ids),
    )
    assert set(RHEL9_BANNER_QUERY_EXPECTED[platform]).issubset(query_ids), (
        platform,
        set(RHEL9_BANNER_QUERY_EXPECTED[platform]) - set(query_ids),
    )
    assert set(RHEL9_DEFAULT_TARGET_QUERY_EXPECTED[platform]).issubset(query_ids), (
        platform,
        set(RHEL9_DEFAULT_TARGET_QUERY_EXPECTED[platform]) - set(query_ids),
    )
    assert set(RHEL9_KERNEL_QUERY_EXPECTED[platform]).issubset(query_ids), (
        platform,
        set(RHEL9_KERNEL_QUERY_EXPECTED[platform]) - set(query_ids),
    )
    assert set(RHEL9_PACKAGE_UPDATE_QUERY_EXPECTED[platform]).issubset(query_ids), (
        platform,
        set(RHEL9_PACKAGE_UPDATE_QUERY_EXPECTED[platform]) - set(query_ids),
    )
    assert set(RHEL9_KERNEL_MODULE_QUERY_EXPECTED[platform]).issubset(query_ids), (
        platform,
        set(RHEL9_KERNEL_MODULE_QUERY_EXPECTED[platform]) - set(query_ids),
    )
    for query_id, expected in KUBERNETES_STIG_EXPECTED[platform].items():
        query = next(query for query in report["queries"] if query["query_id"] == query_id)
        query_path = next(
            path.parent
            for path in (ROOT / "queries" / platform.lower() / "kubernetes").glob(
                "*/metadata.json"
            )
            if json.loads(path.read_text())["id"] == query_id
        )
        test_marker = (
            f"/{platform.lower()}/kubernetes/{query_path.name}/test/"
        )
        actual = [
            (
                Path(item["file_name"]).name,
                item["line"],
                item["search_key"],
                item["actual_value"],
            )
            for item in query["files"]
            if test_marker in item["file_name"].replace("\\", "/")
        ]
        assert query["severity"] == "INFO"
        assert sorted(actual) == sorted(expected), (query_id, actual, expected)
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
    for rhel_id, rhel_expected in RHEL9_QUERY_EXPECTED[platform].items():
        rhel_query = next(
            query for query in report["queries"] if query["query_id"] == rhel_id
        )
        rhel_actual = [
            (
                Path(item["file_name"]).name,
                item["line"],
                item["search_key"],
                item["actual_value"],
            )
            for item in rhel_query["files"]
            if "/redhat/rhel9_service_declaration_review/test/"
            in item["file_name"].replace("\\", "/")
        ]
        rhel_expected_full = [
            (
                filename,
                line,
                key,
                f"{value}. "
                f"{RHEL9_FILE_SUFFIX if 'V-258039' in key else RHEL9_SERVICE_SUFFIX}",
            )
            for filename, line, key, value in rhel_expected
        ]
        assert rhel_query["severity"] == "INFO"
        assert sorted(rhel_actual) == sorted(rhel_expected_full), rhel_actual
    for package_id, package_expected in RHEL9_PACKAGE_QUERY_EXPECTED[platform].items():
        package_query = next(
            query for query in report["queries"] if query["query_id"] == package_id
        )
        package_actual = [
            (
                Path(item["file_name"]).name,
                item["line"],
                item["search_key"],
                item["actual_value"],
            )
            for item in package_query["files"]
            if "/redhat/rhel9_package_declaration_review/test/"
            in item["file_name"].replace("\\", "/")
        ]
        package_expected_full = [
            (filename, line, key, f"{value}. {RHEL9_PACKAGE_SUFFIX}")
            for filename, line, key, value in package_expected
        ]
        assert package_query["severity"] == "INFO"
        assert sorted(package_actual) == sorted(package_expected_full), package_actual
    for sysctl_id, sysctl_expected in RHEL9_SYSCTL_QUERY_EXPECTED[platform].items():
        sysctl_query = next(
            query for query in report["queries"] if query["query_id"] == sysctl_id
        )
        sysctl_actual = [
            (
                Path(item["file_name"]).name,
                item["line"],
                item["search_key"],
                item["actual_value"],
            )
            for item in sysctl_query["files"]
            if "/redhat/rhel9_sysctl_declaration_review/test/"
            in item["file_name"].replace("\\", "/")
        ]
        sysctl_expected_full = [
            (filename, line, key, f"{value}. {RHEL9_SYSCTL_SUFFIX}")
            for filename, line, key, value in sysctl_expected
        ]
        assert sysctl_query["severity"] == "INFO"
        assert sorted(sysctl_actual) == sorted(sysctl_expected_full), sysctl_actual
    for mount_id, mount_expected in RHEL9_MOUNT_QUERY_EXPECTED[platform].items():
        mount_query = next(query for query in report["queries"] if query["query_id"] == mount_id)
        mount_actual = [
            (Path(item["file_name"]).name, item["line"], item["search_key"], item["actual_value"])
            for item in mount_query["files"]
            if "/redhat/rhel9_mount_declaration_review/test/"
            in item["file_name"].replace("\\", "/")
        ]
        mount_expected_full = [
            (filename, line, key, f"{value}. {RHEL9_MOUNT_SUFFIX}")
            for filename, line, key, value in mount_expected
        ]
        assert mount_query["severity"] == "INFO"
        assert sorted(mount_actual) == sorted(mount_expected_full), mount_actual
    for ssh_id, ssh_expected in RHEL9_SSH_QUERY_EXPECTED[platform].items():
        ssh_query = next(
            query for query in report["queries"] if query["query_id"] == ssh_id
        )
        ssh_actual = [
            (
                Path(item["file_name"]).name,
                item["line"],
                item["search_key"],
                item["actual_value"],
            )
            for item in ssh_query["files"]
            if "/redhat/rhel9_ssh_declaration_review/test/"
            in item["file_name"].replace("\\", "/")
        ]
        ssh_expected_full = [
            (filename, line, key, f"{value}. {RHEL9_SSH_SUFFIX}")
            for filename, line, key, value in ssh_expected
        ]
        assert ssh_query["severity"] == "INFO"
        assert sorted(ssh_actual) == sorted(ssh_expected_full), ssh_actual
    for account_id, account_expected in RHEL9_ACCOUNT_POLICY_QUERY_EXPECTED[platform].items():
        account_query = next(
            query for query in report["queries"] if query["query_id"] == account_id
        )
        account_actual = [
            (
                Path(item["file_name"]).name,
                item["line"],
                item["search_key"],
                item["actual_value"],
            )
            for item in account_query["files"]
            if "/redhat/rhel9_account_policy_declaration_review/test/"
            in item["file_name"].replace("\\", "/")
        ]
        account_expected_full = [
            (filename, line, key, f"{value}. {RHEL9_ACCOUNT_POLICY_SUFFIX}")
            for filename, line, key, value in account_expected
        ]
        assert account_query["severity"] == "INFO"
        assert sorted(account_actual) == sorted(account_expected_full), account_actual
    for ssh_file_id, ssh_file_expected in RHEL9_SSH_FILE_QUERY_EXPECTED[platform].items():
        ssh_file_query = next(
            query for query in report["queries"] if query["query_id"] == ssh_file_id
        )
        ssh_file_actual = [
            (
                Path(item["file_name"]).name,
                item["line"],
                item["search_key"],
                item["actual_value"],
            )
            for item in ssh_file_query["files"]
            if "/redhat/rhel9_ssh_file_metadata_review/test/"
            in item["file_name"].replace("\\", "/")
        ]
        ssh_file_expected_full = [
            (filename, line, key, f"{value}. {RHEL9_SSH_FILE_SUFFIX}")
            for filename, line, key, value in ssh_file_expected
        ]
        assert ssh_file_query["severity"] == "INFO"
        assert sorted(ssh_file_actual) == sorted(ssh_file_expected_full), ssh_file_actual
        if platform == "Ansible":
            ssh_file_cross_actual = [
                (
                    Path(item["file_name"]).name,
                    item["line"],
                    item["search_key"],
                    item["actual_value"],
                )
                for item in ssh_file_query["files"]
                if "/redhat/rhel9_ssh_declaration_review/test/"
                in item["file_name"].replace("\\", "/")
            ]
            ssh_file_cross_expected_full = [
                (filename, line, key, f"{value}. {RHEL9_SSH_FILE_SUFFIX}")
                for filename, line, key, value in RHEL9_SSH_FILE_CROSS_EXPECTED
            ]
            assert sorted(ssh_file_cross_actual) == sorted(
                ssh_file_cross_expected_full
            ), ssh_file_cross_actual
            assert len(ssh_file_query["files"]) == (
                len(ssh_file_expected_full) + len(ssh_file_cross_expected_full)
            ), ssh_file_query["files"]
    for systemd_id, systemd_expected in RHEL9_SYSTEMD_QUERY_EXPECTED[platform].items():
        systemd_query = next(
            query for query in report["queries"] if query["query_id"] == systemd_id
        )
        systemd_actual = [
            (
                Path(item["file_name"]).name,
                item["line"],
                item["search_key"],
                item["actual_value"],
            )
            for item in systemd_query["files"]
            if "/redhat/rhel9_systemd_ctrl_alt_del_declaration_review/test/"
            in item["file_name"].replace("\\", "/")
        ]
        systemd_expected_full = [
            (
                filename,
                line,
                key,
                f"{value}. "
                f"{RHEL9_SYSTEMD_INI_SUFFIX if 'option=CtrlAltDelBurstAction' in value else RHEL9_SYSTEMD_TEXT_SUFFIX}",
            )
            for filename, line, key, value, _ in systemd_expected
        ]
        assert systemd_query["severity"] == "INFO"
        assert sorted(systemd_actual) == sorted(systemd_expected_full), systemd_actual
        assert len(systemd_query["files"]) == len(systemd_expected_full), (
            systemd_query["files"]
        )
    for banner_id, banner_expected in RHEL9_BANNER_QUERY_EXPECTED[platform].items():
        banner_query = next(
            query for query in report["queries"] if query["query_id"] == banner_id
        )
        banner_actual = [
            (
                Path(item["file_name"]).name,
                item["line"],
                item["search_key"],
                item["actual_value"],
            )
            for item in banner_query["files"]
            if "/redhat/rhel9_login_banner_content_review/test/"
            in item["file_name"].replace("\\", "/")
        ]
        banner_expected_full = [
            (filename, line, key, f"{value}. {RHEL9_BANNER_SUFFIX}")
            for filename, line, key, value in banner_expected
        ]
        assert banner_query["severity"] == "INFO"
        assert sorted(banner_actual) == sorted(banner_expected_full), banner_actual
        assert len(banner_query["files"]) == len(banner_expected_full), (
            banner_query["files"]
        )
    for target_id, target_expected in RHEL9_DEFAULT_TARGET_QUERY_EXPECTED[platform].items():
        target_query = next(
            query for query in report["queries"] if query["query_id"] == target_id
        )
        target_actual = [
            (
                Path(item["file_name"]).name,
                item["line"],
                item["search_key"],
                item["actual_value"],
            )
            for item in target_query["files"]
            if "/redhat/rhel9_default_target_symlink_review/test/"
            in item["file_name"].replace("\\", "/")
        ]
        target_expected_full = [
            (filename, line, key, f"{value}. {RHEL9_DEFAULT_TARGET_SUFFIX}")
            for filename, line, key, value in target_expected
        ]
        assert target_query["severity"] == "INFO"
        assert sorted(target_actual) == sorted(target_expected_full), target_actual
        assert len(target_query["files"]) == len(target_expected_full), (
            target_query["files"]
        )
    for kernel_id, kernel_expected in RHEL9_KERNEL_QUERY_EXPECTED[platform].items():
        kernel_query = next(
            query for query in report["queries"] if query["query_id"] == kernel_id
        )
        kernel_actual = [
            (
                Path(item["file_name"]).name,
                item["line"],
                item["search_key"],
                item["actual_value"],
            )
            for item in kernel_query["files"]
            if "/redhat/rhel9_kernel_boot_argument_review/test/"
            in item["file_name"].replace("\\", "/")
        ]
        kernel_expected_full = [
            (
                filename,
                line,
                key,
                f"{value}. "
                f"{RHEL9_KERNEL_ROLE_SUFFIX if value.startswith('role=') else RHEL9_KERNEL_FILE_SUFFIX}",
            )
            for filename, line, key, value in kernel_expected
        ]
        assert kernel_query["severity"] == "INFO"
        assert sorted(kernel_actual) == sorted(kernel_expected_full), kernel_actual
        assert len(kernel_query["files"]) == len(kernel_expected_full), (
            kernel_query["files"]
        )
    for update_id, update_expected in RHEL9_PACKAGE_UPDATE_QUERY_EXPECTED[platform].items():
        update_query = next(
            query for query in report["queries"] if query["query_id"] == update_id
        )
        update_actual = [
            (
                Path(item["file_name"]).name,
                item["line"],
                item["search_key"],
                item["actual_value"],
            )
            for item in update_query["files"]
            if "/redhat/rhel9_package_update_intent_review/test/"
            in item["file_name"].replace("\\", "/")
        ]
        update_expected_full = [
            (
                filename,
                line,
                RHEL9_PACKAGE_UPDATE_SEARCH_KEY,
                f"{value}. {RHEL9_PACKAGE_UPDATE_SUFFIX}",
            )
            for filename, line, _, _, value in update_expected
        ]
        assert update_query["severity"] == "INFO"
        assert sorted(update_actual) == sorted(update_expected_full), update_actual
        assert len(update_query["files"]) == len(update_expected_full), (
            update_query["files"]
        )
    for module_id, module_expected in RHEL9_KERNEL_MODULE_QUERY_EXPECTED[platform].items():
        module_query = next(
            query for query in report["queries"] if query["query_id"] == module_id
        )
        module_actual = [
            (
                Path(item["file_name"]).name,
                item["line"],
                item["search_key"],
                item["actual_value"],
            )
            for item in module_query["files"]
            if "/redhat/rhel9_kernel_module_disable_review/test/"
            in item["file_name"].replace("\\", "/")
        ]
        module_expected_full = []
        for filename, line, _, _, module_name, value, suffix in module_expected:
            control_id, version = RHEL9_KERNEL_MODULE_CONTROL[module_name]
            actual_value = f"module={module_name}; {value}"
            if suffix:
                actual_value += f". {suffix}"
            module_expected_full.append(
                (
                    filename,
                    line,
                    f"{control_id} {version} kernel module configuration review",
                    actual_value,
                )
            )
        assert module_query["severity"] == "INFO"
        assert sorted(module_actual) == sorted(module_expected_full), module_actual
        assert len(module_query["files"]) == len(module_expected_full), (
            module_query["files"]
        )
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
