#!/usr/bin/env python3
"""Verify Database SRG declaration-review queries against KICS v2.2.3."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)
VERSION_QUERY = "stig_dbms_version_declaration_review"
VERSION_ID = {
    "Terraform": "fdcb75d6-2f10-5d28-b4b3-1f3afb21f954",
    "Ansible": "0f6a234c-d5f9-531e-9fe0-92b881bf3a08",
}
SESSION_LIMIT_QUERY = "stig_postgresql_role_session_limit_review"
SESSION_LIMIT_ID = {
    "Terraform": "04374635-57ce-50e6-8de3-ffcd0dfe52c2",
    "Ansible": "1a1820aa-c5f6-5f38-b0ad-2da19e3e9600",
}
MYSQL_SESSION_LIMIT_QUERY = "stig_mysql_user_session_limit_review"
MYSQL_SESSION_LIMIT_ID = "cdf9ec7f-50a9-478d-b7a3-3ead3d8ffce0"
MYSQL_SESSION_LIMIT_TERRAFORM_ID = "1cdf47ba-d899-4833-94c5-8c63da1bbbd2"
MYSQL_PASSWORD_POLICY_QUERY = "stig_mysql_password_policy_review"
MYSQL_PASSWORD_POLICY_ID = "5c52e979-7c0d-4511-a8a1-93f84f888f4f"
POSTGRES_AUDIT_QUERY = "stig_postgresql_audit_class_review"
POSTGRES_AUDIT_ID = "a972c46b-50a9-4bb7-a8e0-b4bad33cd88b"
CLOUD_SQL_AUDIT_QUERY = "stig_cloudsql_postgresql_audit_review"
CLOUD_SQL_AUDIT_ID = "cb27a23b-c1d9-4288-9952-e8849fd91936"
ENCRYPTION_QUERY = "stig_dbms_at_rest_encryption_review"
ENCRYPTION_ID = {
    "Terraform": "1b0157e9-a7cb-58bd-a751-33309801f89f",
    "Ansible": "1634ca5b-488a-5bb0-9eac-681eef650c2f",
}
AUDIT_EXPORT_QUERY = "stig_rds_audit_export_review"
AUDIT_EXPORT_ID = {
    "Terraform": "d9e848b3-a5cc-5b9f-b927-da162192ceee",
    "Ansible": "61a104a8-33f9-540d-ba73-8f64bda884e1",
}
GRANT_QUERY = "stig_database_grant_declaration_review"
GRANT_QUERY_ID = {
    "Terraform": "b07cd136-6b36-555c-881b-92f9626c5bbe",
    "Ansible": "b36d8e0b-d31b-591e-9b54-06266753a33e",
}
AUTHENTICATION_QUERY = "stig_database_authentication_integration_review"
AUTHENTICATION_QUERY_ID = {
    "Terraform": "8b060588-e2da-57fb-bce1-89d330f848d6",
    "Ansible": "93d03b61-b14a-5c89-8099-27b3d5459223",
}
OWNER_QUERY = "stig_postgresql_owner_declaration_review"
OWNER_QUERY_ID = {
    "Terraform": "52d542b3-2a60-5607-821a-00159a0d2396",
    "Ansible": "6ddb3978-4c76-5d41-8a5c-2d63a87db81f",
}
DDL_QUERY = "stig_database_ddl_privilege_review"
DDL_QUERY_ID = {
    "Terraform": "52932f76-4828-55b7-9d40-0dfa96811825",
    "Ansible": "92991306-9113-5d0f-97e4-dc729797f0e4",
}


def scan(platform, query_name):
    query_dir = ROOT / "queries" / platform.lower() / "database" / query_name
    with tempfile.TemporaryDirectory(prefix="kics-database-stig-") as output:
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{query_dir / 'test'}:/fixtures:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/fixtures",
            "-q", f"/queries/{platform.lower()}/database/{query_name}",
            "-t", platform,
            "-o", "/output",
            "--report-formats", "json",
            "--disable-secrets",
            "--ignore-on-exit", "results",
            "--no-progress",
            "--ci",
        ]
        completed = subprocess.run(command, capture_output=True, text=True)
        report_path = Path(output) / "results.json"
        assert report_path.is_file(), (completed.returncode, completed.stdout, completed.stderr)
        report = json.loads(report_path.read_text())
        assert completed.returncode == 0, (completed.stdout, completed.stderr)
        assert report["kics_version"] == "v2.2.3", report["kics_version"]
        assert report["queries_total"] == 1, report
        assert report["queries_failed_to_execute"] == 0, (
            report, completed.stdout, completed.stderr
        )
        assert report["files_failed_to_scan"] == 0, report
        assert report["files_parsed"] == len(list((query_dir / "test").iterdir())), report
        assert "Queries failed to execute: 0" in completed.stdout
        assert "failed to parse file content" not in completed.stdout.lower()
        return report["queries"][0], completed.stdout


def verify_version_query(platform):
    query, log = scan(platform, VERSION_QUERY)
    assert query["query_id"] == VERSION_ID[platform]
    assert query["severity"] == "INFO"

    if platform == "Terraform":
        expected = {
            ("positive.tf", 1, "aws_db_instance[postgres_primary].engine_version",
             "engine=postgres; version=16.4. IaC does not establish the running DBMS version or vendor support lifecycle."),
            ("positive.tf", 6, "aws_rds_cluster[aurora_mysql].engine_version",
             "engine=aurora-mysql; version=8.0.mysql_aurora.3.08.0. IaC does not establish the running DBMS version or vendor support lifecycle."),
            ("positive.tf", 11, "azurerm_postgresql_flexible_server[postgres_flexible].version",
             "engine=PostgreSQL; version=16. IaC does not establish the running DBMS version or vendor support lifecycle."),
            ("positive.tf", 15, "google_sql_database_instance[mysql_cloud_sql].database_version",
             "engine=engine encoded in database_version; version=MYSQL_8_4. IaC does not establish the running DBMS version or vendor support lifecycle."),
            ("positive.tf", 19, "oci_database_autonomous_database[oracle_autonomous].db_version",
             "engine=Oracle Autonomous Database; version=19c. IaC does not establish the running DBMS version or vendor support lifecycle."),
            ("unknown.tf", 1, "aws_db_instance[provider_selected].engine_version",
             "engine=mysql; version=unknown (not declared; provider/service default or runtime value not established). IaC does not establish the running DBMS version or vendor support lifecycle."),
            ("unknown.tf", 5, "aws_db_instance[expression_version].engine_version",
             "engine=postgres; version=unknown (expression or template; provider/service default or runtime value not established). IaC does not establish the running DBMS version or vendor support lifecycle."),
            ("unknown.tf", 10, "aws_db_instance[null_version].engine_version",
             "engine=postgres; version=unknown (null or non-scalar; provider/service default or runtime value not established). IaC does not establish the running DBMS version or vendor support lifecycle."),
            ("unknown.tf", 15, "google_sql_database_instance[unknown_version].database_version",
             "engine=engine encoded in database_version; version=unknown (expression or template; provider/service default or runtime value not established). IaC does not establish the running DBMS version or vendor support lifecycle."),
            ("unknown.tf", 19, "aws_db_instance[dynamic_version].engine_version",
             "engine=postgres; version=unknown (dynamic engine_version block; evaluated value unavailable). IaC does not establish the running DBMS version or vendor support lifecycle."),
        }
        assert len(query["files"]) == len(expected), query
    else:
        expected = {
            ("positive.yaml", 2, "amazon.aws.rds_instance[AWS PostgreSQL RDS].engine_version",
             "engine=postgres; version=16.4. The task declaration does not establish execution, the running DBMS version, or vendor support lifecycle."),
            ("positive.yaml", 8, "azure.azcollection.azure_rm_postgresqlflexibleserver[Azure PostgreSQL Flexible Server].version",
             "engine=PostgreSQL; version=16. The task declaration does not establish execution, the running DBMS version, or vendor support lifecycle."),
            ("positive.yaml", 13, "google.cloud.gcp_sql_instance[Google Cloud SQL MySQL].database_version",
             "engine=engine encoded in database_version; version=MYSQL_8_4. The task declaration does not establish execution, the running DBMS version, or vendor support lifecycle."),
            ("positive.yaml", 18, "oracle.oci.oci_database_autonomous_database[OCI Autonomous Oracle].db_version",
             "engine=Oracle Autonomous Database; version=19c. The task declaration does not establish execution, the running DBMS version, or vendor support lifecycle."),
            ("positive.yaml", 29, "amazon.aws.rds_cluster[Aurora PostgreSQL cluster version].engine_version",
             "engine=aurora-postgresql; version=16.4. The task declaration does not establish execution, the running DBMS version, or vendor support lifecycle."),
            ("unknown.yaml", 2, "rds_instance[AWS default selected version].engine_version",
             "engine=mysql; version=unknown (not declared; provider/service default or runtime value not established). The task declaration does not establish execution, the running DBMS version, or vendor support lifecycle."),
            ("unknown.yaml", 6, "azure_rm_postgresqlflexibleserver[PostgreSQL version uses an Ansible expression].version",
             "engine=PostgreSQL; version=unknown (expression or template; provider/service default or runtime value not established). The task declaration does not establish execution, the running DBMS version, or vendor support lifecycle."),
            ("unknown.yaml", 11, "oci_database_autonomous_database[OCI version is explicitly null].db_version",
             "engine=Oracle Autonomous Database; version=unknown (null or non-scalar; provider/service default or runtime value not established). The task declaration does not establish execution, the running DBMS version, or vendor support lifecycle."),
            ("unknown.yaml", 16, "gcp_sql_instance[GCP module default is visible but not a deployed version].database_version",
             "engine=engine encoded in database_version; version=unknown (not declared; module documentation lists MYSQL_5_6 default). The task declaration does not establish execution, the running DBMS version, or vendor support lifecycle."),
            ("unknown.yaml", 20, "rds_cluster[Aurora cluster version omitted].engine_version",
             "engine=aurora-mysql; version=unknown (not declared; provider/service default or runtime value not established). The task declaration does not establish execution, the running DBMS version, or vendor support lifecycle."),
        }
        assert len(query["files"]) == len(expected), query
        assert "failed to parse file content" not in log.lower()

    actual = {
        (
            Path(item["file_name"]).name,
            item["line"],
            item["search_key"],
            item["actual_value"],
        )
        for item in query["files"]
    }
    assert actual == expected, (actual, expected)


def verify_session_limit_query(platform):
    query, log = scan(platform, SESSION_LIMIT_QUERY)
    assert query["query_id"] == SESSION_LIMIT_ID[platform]
    assert query["severity"] == "INFO"

    if platform == "Terraform":
        expected = {
            ("positive.tf", 1, "postgresql_role[limited_login].connection_limit",
             "PostgreSQL login role connection_limit=20. The organization-defined limit, effective role state, and other database engines are not established."),
            ("positive.tf", 7, "postgresql_role[default_unlimited_login].connection_limit",
             "PostgreSQL login role connection_limit=unknown (not declared; provider documentation default is -1, meaning no limit). The organization-defined limit, effective role state, and other database engines are not established."),
            ("positive.tf", 12, "postgresql_role[unknown_limit].connection_limit",
             "PostgreSQL login role connection_limit=unknown (expression or template). The organization-defined limit, effective role state, and other database engines are not established."),
            ("positive.tf", 18, "postgresql_role[unknown_login].login",
             "login status is unknown; connection_limit=10. The organization-defined limit and effective role state are not established."),
            ("positive.tf", 24, "postgresql_role[dynamic_limit].connection_limit",
             "PostgreSQL login role connection_limit=unknown (dynamic connection_limit block; evaluated value unavailable). The organization-defined limit, effective role state, and other database engines are not established."),
            ("positive.tf", 37, "postgresql_role[null_limit].connection_limit",
             "PostgreSQL login role connection_limit=unknown (null or non-numeric). The organization-defined limit, effective role state, and other database engines are not established."),
            ("positive.tf", 43, "postgresql_role[non_numeric_limit].connection_limit",
             "PostgreSQL login role connection_limit=unknown (non-numeric literal). The organization-defined limit, effective role state, and other database engines are not established."),
        }
    else:
        expected = {
            ("positive.yaml", 2, "community.postgresql.postgresql_user[PostgreSQL account with an explicit limit].conn_limit",
             "PostgreSQL user task conn_limit=20. Task execution, the organization-defined limit, effective role state, and other database engines are not established."),
            ("positive.yaml", 8, "postgresql_user[PostgreSQL account with an unknown limit].conn_limit",
             "PostgreSQL user task conn_limit=unknown (expression or template). Task execution, the organization-defined limit, effective role state, and other database engines are not established."),
            ("positive.yaml", 14, "community.postgresql.postgresql_user[PostgreSQL account with an omitted limit].conn_limit",
             "PostgreSQL user task conn_limit=unknown (not declared; no Ansible value inferred). Task execution, the organization-defined limit, effective role state, and other database engines are not established."),
            ("positive.yaml", 19, "community.postgresql.postgresql_user[PostgreSQL account with a null limit].conn_limit",
             "PostgreSQL user task conn_limit=unknown (null or non-numeric). Task execution, the organization-defined limit, effective role state, and other database engines are not established."),
        }

    actual = {
        (
            Path(item["file_name"]).name,
            item["line"],
            item["search_key"],
            item["actual_value"],
        )
        for item in query["files"]
    }
    assert actual == expected, (actual, expected)
    assert "failed to parse file content" not in log.lower()


def verify_mysql_session_limit_query():
    query, _ = scan("Ansible", MYSQL_SESSION_LIMIT_QUERY)
    assert query["query_id"] == MYSQL_SESSION_LIMIT_ID
    assert query["severity"] == "INFO"
    expected_cases = {
        (2, "ansible.mysql.mysql_user", "Explicit MySQL account connection limit", "present", "4"),
        (8, "mysql_user", "Zero uses global fallback on MySQL", "present", "0"),
        (14, "ansible.mysql.mysql_user", "Missing limits", "present", "unknown (resource_limits not declared)"),
        (18, "ansible.mysql.mysql_user", "Missing connection limit", "present", "unknown (MAX_USER_CONNECTIONS not declared)"),
        (24, "ansible.mysql.mysql_user", "Null connection limit", "present", "unknown (null, template, or non-numeric)"),
        (30, "mysql_user", "Templated connection limit", "present", "unknown (null, template, or non-numeric)"),
        (36, "ansible.mysql.mysql_user", "Templated resource limits", "present", "unknown (resource_limits null, template, or non-object)"),
        (41, "ansible.mysql.mysql_user", "Null resource limits", "present", "unknown (resource_limits null, template, or non-object)"),
        (46, "mysql_user", "Unknown task state", "unknown", "2"),
        (53, "ansible.mysql.mysql_user", "Null task state", "unknown", "3"),
        (60, "ansible.mysql.mysql_user", "Nonnumeric connection limit", "present", "unknown (null, template, or non-numeric)"),
    }
    expected = {
        (
            "positive.yaml",
            line,
            f"{module}[{name}].resource_limits.MAX_USER_CONNECTIONS",
            f"MySQL or MariaDB user task state={state}; MAX_USER_CONNECTIONS={limit}. "
            "Task execution, global fallback, engine version, effective account limits, "
            "and the organization-defined threshold are not established.",
        )
        for line, module, name, state, limit in expected_cases
    }
    global_cases = {
        (2, "ansible.mysql.mysql_variables", "Set global connection limit", "8", "global"),
        (7, "mysql_variables", "Persist zero fallback", "0", "persist"),
        (13, "ansible.mysql.mysql_variables", "Read current global limit", "not declared (read-only task)", "global"),
        (17, "ansible.mysql.mysql_variables", "Templated global value and mode", "unknown (template)", "unknown"),
        (23, "ansible.mysql.mysql_variables", "Null global value", "unknown (null or non-scalar)", "global"),
        (28, "mysql_variables", "Persist-only global limit", "12", "persist_only"),
    }
    expected.update(
        (
            "global.yaml",
            line,
            f"{module}[{name}].value",
            f"MySQL max_user_connections task value={value}; mode={mode}. "
            "Task execution, server identity, effective account limits, "
            "and the organization-defined threshold are not established.",
        )
        for line, module, name, value, mode in global_cases
    )
    actual = {
        (Path(item["file_name"]).name, item["line"], item["search_key"], item["actual_value"])
        for item in query["files"]
    }
    assert actual == expected, (actual, expected)
    for item in query["files"]:
        assert item["search_line"] == item["line"]
        if item["search_key"].endswith(".value"):
            assert item["expected_value"] == (
                "Review the declared MySQL global connection limit for V-206519; "
                "this INFO signal does not assess an organization-defined threshold"
            )
        else:
            assert item["expected_value"] == (
                "Review the declared MySQL or MariaDB account connection limit for V-206519; "
                "this INFO signal does not assess an organization-defined threshold"
            )


def verify_mysql_terraform_session_limit_query():
    query, _ = scan("Terraform", MYSQL_SESSION_LIMIT_QUERY)
    assert query["query_id"] == MYSQL_SESSION_LIMIT_TERRAFORM_ID
    assert query["severity"] == "INFO"
    cases = {
        (1, "limited", "5"),
        (6, "zero", "0"),
        (11, "omitted", "unknown (not declared; provider documents default 0)"),
        (15, "expression", "unknown (null, expression, or non-numeric)"),
        (20, "null_limit", "unknown (null, expression, or non-numeric)"),
        (25, "dynamic_limit", "unknown (dynamic block)"),
    }
    expected = {
        (
            "positive.tf", line, f"mysql_user[{name}].max_user_connections",
            f"MySQL user max_user_connections={value}. Engine version, account applicability, "
            "global fallback, effective limits, and the organization-defined threshold are not established.",
        )
        for line, name, value in cases
    }
    actual = {
        (Path(item["file_name"]).name, item["line"], item["search_key"], item["actual_value"])
        for item in query["files"]
    }
    assert actual == expected, (actual, expected)
    for item in query["files"]:
        assert item["search_line"] == item["line"]
        assert item["expected_value"] == (
            "Review the declared MySQL account connection limit for V-206519; "
            "this INFO signal does not assess an organization-defined threshold"
        )


def verify_mysql_password_policy_query():
    query, _ = scan("Ansible", MYSQL_PASSWORD_POLICY_QUERY)
    assert query["query_id"] == MYSQL_PASSWORD_POLICY_ID
    assert query["severity"] == "INFO"
    cases = {
        (2, "ansible.mysql.mysql_variables", "Declare password lifetime", "default_password_lifetime", "180", "persist"),
        (8, "mysql_variables", "Declare password history", "password_history", "5", "global"),
        (13, "mysql_variables", "Declare zero lifetime", "default_password_lifetime", "0", "persist_only"),
        (19, "mysql_variables", "Read current history", "password_history", "not declared (read-only task)", "global"),
        (23, "ansible.mysql.mysql_variables", "Unknown lifetime value", "default_password_lifetime", "unknown (template)", "unknown"),
        (29, "ansible.mysql.mysql_variables", "Null history", "password_history", "unknown (null or non-scalar)", "global"),
    }
    expected = {
        (
            "positive.yaml", line, f"{module}[{name}].value",
            f"MySQL variable={variable}; value={value}; mode={mode}. "
            "Engine version, task execution, account overrides, password applicability, "
            "and effective policy are not established.",
        )
        for line, module, name, variable, value, mode in cases
    }
    user_cases = {
        (2, "ansible.mysql.mysql_user", "Account with interval expiration", "present", "interval", "90"),
        (8, "mysql_user", "Account using global expiration", "present", "default", "unknown (not declared)"),
        (13, "mysql_user", "Account with expiration disabled", "present", "never", "unknown (not declared)"),
        (18, "ansible.mysql.mysql_user", "Account requiring immediate expiration", "present", "now", "unknown (not declared)"),
        (23, "ansible.mysql.mysql_user", "Account with omitted expiration", "present", "unknown (not declared)", "unknown (not declared)"),
        (27, "mysql_user", "Account with unknown interval", "present", "interval", "unknown (null, template, or non-numeric)"),
        (33, "ansible.mysql.mysql_user", "Account with null expiration", "present", "unknown (null, template, or invalid)", "unknown (null, template, or non-numeric)"),
        (39, "mysql_user", "Account with unknown expiration and state", "unknown", "unknown (null, template, or invalid)", "90"),
        (46, "mysql_user", "Account with null state and missing interval", "unknown", "interval", "unknown (not declared)"),
    }
    expected.update(
        (
            "users.yaml", line, f"{module}[{name}].password_expire",
            f"MySQL user task state={state}; password_expire={expiration}; "
            f"password_expire_interval={interval}. Interval applies only when expiration is interval. "
            "Engine version, task execution, password applicability, and effective policy are not established.",
        )
        for line, module, name, state, expiration, interval in user_cases
    )
    actual = {
        (Path(item["file_name"]).name, item["line"], item["search_key"], item["actual_value"])
        for item in query["files"]
    }
    assert actual == expected, (actual, expected)
    for item in query["files"]:
        assert item["search_line"] == item["line"]
        assert item["expected_value"] == (
            "Review this password policy declaration for V-206555; "
            "this INFO signal does not establish compliance"
        )


def verify_postgresql_audit_class_query():
    query, _ = scan("Ansible", POSTGRES_AUDIT_QUERY)
    assert query["query_id"] == POSTGRES_AUDIT_ID
    assert query["severity"] == "INFO"
    cases = {
        (2, "community.postgresql.postgresql_alter_system", "Declare audit classes", "read, write"),
        (7, "postgresql_alter_system", "Disable session classes explicitly", "none"),
        (12, "postgresql_alter_system", "Reset audit classes", "reset (effective value unknown)"),
        (17, "community.postgresql.postgresql_alter_system", "Unknown audit classes", "unknown (template)"),
        (22, "postgresql_alter_system", "Missing audit classes", "unknown (not declared)"),
        (26, "community.postgresql.postgresql_alter_system", "Null audit classes", "unknown (null or non-string)"),
        (31, "postgresql_alter_system", "Declare classes excluding role", "all, -role"),
    }
    expected = {
        (
            "positive.yaml", line, f"{module}[{name}].value",
            f"PostgreSQL pgaudit.log task value={value}. Extension availability, task execution, "
            "startup activation, required audit events, and effective logging are not established.",
        )
        for line, module, name, value in cases
    }
    cloud_cases = {
        (2, "google.cloud.gcp_sql_instance", "PostgreSQL audit flags", "present", "cloudsql.enable_pgaudit", "on"),
        (2, "google.cloud.gcp_sql_instance", "PostgreSQL audit flags", "present", "pgaudit.log", "all, -role"),
        (12, "gcp_sql_instance", "Unknown PostgreSQL audit settings", "unknown", "cloudsql.enable_pgaudit", "unknown (settings or database_flags not a declared list)"),
        (12, "gcp_sql_instance", "Unknown PostgreSQL audit settings", "unknown", "pgaudit.log", "unknown (settings or database_flags not a declared list)"),
        (18, "gcp_sql_instance", "Duplicate and null flags", "present", "cloudsql.enable_pgaudit", "unknown (null or non-string)"),
        (18, "gcp_sql_instance", "Duplicate and null flags", "present", "pgaudit.log", "unknown (duplicate flag declarations)"),
        (30, "gcp_sql_instance", "Missing one audit flag", "present", "cloudsql.enable_pgaudit", "unknown (flag not declared or names unresolved)"),
        (30, "gcp_sql_instance", "Missing one audit flag", "present", "pgaudit.log", "unknown (template)"),
        (38, "gcp_sql_instance", "Unresolved flag name", "present", "cloudsql.enable_pgaudit", "unknown (flag names unresolved)"),
        (38, "gcp_sql_instance", "Unresolved flag name", "present", "pgaudit.log", "unknown (flag names unresolved)"),
    }
    expected.update(
        (
            "cloud_sql.yaml", line, f"{module}[{name}].settings.database_flags[{flag}]",
            f"Cloud SQL PostgreSQL task state={state}; {flag}={value}. "
            "Extension creation, task execution, startup activation, required audit events, "
            "and effective logging are not established.",
        )
        for line, module, name, state, flag, value in cloud_cases
    )
    actual = {
        (Path(item["file_name"]).name, item["line"], item["search_key"], item["actual_value"])
        for item in query["files"]
    }
    assert actual == expected, (actual, expected)
    for item in query["files"]:
        assert item["search_line"] == item["line"]
        if Path(item["file_name"]).name == "cloud_sql.yaml":
            prefix = "Review this Cloud SQL audit flag"
        else:
            prefix = "Review this pgAudit session logging declaration"
        assert item["expected_value"] == (
            f"{prefix} for V-206523, V-206527, V-206616, and V-206624; "
            "this INFO signal does not establish compliance"
        )


def verify_cloud_sql_terraform_audit_query():
    query, _ = scan("Terraform", CLOUD_SQL_AUDIT_QUERY)
    assert query["query_id"] == CLOUD_SQL_AUDIT_ID
    assert query["severity"] == "INFO"
    cases = {
        (1, "postgres_flags", "cloudsql.enable_pgaudit", "on"),
        (1, "postgres_flags", "pgaudit.log", "all,-role"),
        (15, "one_flag", "cloudsql.enable_pgaudit", "unknown (flag not declared)"),
        (15, "one_flag", "pgaudit.log", "unknown (expression or template)"),
        (25, "no_flags", "cloudsql.enable_pgaudit", "unknown (settings or database_flags not a declared list)"),
        (25, "no_flags", "pgaudit.log", "unknown (settings or database_flags not a declared list)"),
        (32, "dynamic_flags", "cloudsql.enable_pgaudit", "unknown (settings or database_flags not a declared list)"),
        (32, "dynamic_flags", "pgaudit.log", "unknown (settings or database_flags not a declared list)"),
        (45, "duplicate_flags", "cloudsql.enable_pgaudit", "unknown (flag not declared)"),
        (45, "duplicate_flags", "pgaudit.log", "unknown (duplicate flag declarations)"),
        (59, "unknown_name", "cloudsql.enable_pgaudit", "unknown (flag names unresolved)"),
        (59, "unknown_name", "pgaudit.log", "unknown (flag names unresolved)"),
        (69, "null_and_missing", "cloudsql.enable_pgaudit", "unknown (not declared)"),
        (69, "null_and_missing", "pgaudit.log", "unknown (null or non-string)"),
        (82, "dynamic_settings", "cloudsql.enable_pgaudit", "unknown (settings or database_flags not a declared list)"),
        (82, "dynamic_settings", "pgaudit.log", "unknown (settings or database_flags not a declared list)"),
    }
    expected = {
        (
            "positive.tf", line, f"google_sql_database_instance[{name}].settings.database_flags[{flag}]",
            f"Cloud SQL PostgreSQL {flag}={value}. Extension creation, deployment, "
            "startup activation, required audit events, and effective logging are not established.",
        )
        for line, name, flag, value in cases
    }
    actual = {
        (Path(item["file_name"]).name, item["line"], item["search_key"], item["actual_value"])
        for item in query["files"]
    }
    assert actual == expected, (actual, expected)
    for item in query["files"]:
        assert item["search_line"] == item["line"]
        assert item["expected_value"] == (
            "Review this Cloud SQL audit flag for V-206523, V-206527, V-206616, and V-206624; "
            "this INFO signal does not establish compliance"
        )


def verify_encryption_query(platform):
    query, log = scan(platform, ENCRYPTION_QUERY)
    assert query["query_id"] == ENCRYPTION_ID[platform]
    assert query["severity"] == "INFO"

    if platform == "Terraform":
        expected = {
            ("positive.tf", 1, "aws_db_instance[encrypted_postgres].storage_encrypted",
             "AWS RDS storage_encrypted=true. IaC does not establish effective encryption, data scope, key approval, integrity protection, or physical safeguards."),
            ("positive.tf", 6, "aws_rds_cluster[explicitly_unencrypted].storage_encrypted",
             "AWS RDS storage_encrypted=false. IaC does not establish effective encryption, data scope, key approval, integrity protection, or physical safeguards."),
            ("positive.tf", 11, "aws_db_instance[unknown_encryption].storage_encrypted",
             "AWS RDS storage_encrypted=unknown (expression or template). IaC does not establish effective encryption, data scope, key approval, integrity protection, or physical safeguards."),
            ("positive.tf", 16, "aws_rds_cluster[omitted_encryption].storage_encrypted",
             "AWS RDS storage_encrypted=unknown (not declared; defaults vary by resource/mode/source and effective state is not inferred). IaC does not establish effective encryption, data scope, key approval, integrity protection, or physical safeguards."),
            ("positive.tf", 20, "aws_db_instance[null_encryption].storage_encrypted",
             "AWS RDS storage_encrypted=unknown (null or non-boolean). IaC does not establish effective encryption, data scope, key approval, integrity protection, or physical safeguards."),
            ("positive.tf", 25, "aws_rds_cluster[dynamic_encryption].storage_encrypted",
             "AWS RDS storage_encrypted=unknown (dynamic storage_encrypted block; evaluated value unavailable). IaC does not establish effective encryption, data scope, key approval, integrity protection, or physical safeguards."),
            ("provider_encryption.tf", 1, "azurerm_mssql_database[explicitly_disabled_tde].transparent_data_encryption_enabled",
             "Azure SQL transparent_data_encryption_enabled=false. IaC does not establish effective TDE, key approval, integrity protection, or physical safeguards."),
            ("provider_encryption.tf", 6, "azurerm_mssql_database[default_tde].transparent_data_encryption_enabled",
             "Azure SQL transparent_data_encryption_enabled=unknown (not declared; AzureRM documents default true; deployed TDE state is not inferred). IaC does not establish effective TDE, key approval, integrity protection, or physical safeguards."),
            ("provider_encryption.tf", 10, "azurerm_mssql_database[unknown_tde].transparent_data_encryption_enabled",
             "Azure SQL transparent_data_encryption_enabled=unknown (expression or template). IaC does not establish effective TDE, key approval, integrity protection, or physical safeguards."),
            ("provider_encryption.tf", 15, "azurerm_mssql_database[null_tde].transparent_data_encryption_enabled",
             "Azure SQL transparent_data_encryption_enabled=unknown (null or non-boolean). IaC does not establish effective TDE, key approval, integrity protection, or physical safeguards."),
            ("provider_encryption.tf", 20, "google_sql_database_instance[cmek_declared].encryption_key_name",
             "Google Cloud SQL encryption_key_name=projects/example/locations/us/keyRings/db/cryptoKeys/data. IaC does not establish required key permissions, effective encryption, key approval, or physical safeguards."),
            ("provider_encryption.tf", 25, "google_sql_database_instance[cmek_omitted].encryption_key_name",
             "Google Cloud SQL encryption_key_name=unknown (not declared; CMEK is optional and effective encryption is not inferred). IaC does not establish required key permissions, effective encryption, key approval, or physical safeguards."),
            ("provider_encryption.tf", 29, "google_sql_database_instance[cmek_unknown].encryption_key_name",
             "Google Cloud SQL encryption_key_name=unknown (expression or template). IaC does not establish required key permissions, effective encryption, key approval, or physical safeguards."),
            ("provider_encryption.tf", 34, "google_sql_database_instance[cmek_null].encryption_key_name",
             "Google Cloud SQL encryption_key_name=unknown (null or unsupported value). IaC does not establish required key permissions, effective encryption, key approval, or physical safeguards."),
        }
    else:
        expected = {
            ("positive.yaml", 2, "amazon.aws.rds_instance[Encrypted RDS PostgreSQL].storage_encrypted",
             "AWS RDS task storage_encrypted=true. Task execution, effective encryption, data scope, key approval, integrity protection, and physical safeguards are not established."),
            ("positive.yaml", 8, "amazon.aws.rds_cluster[Aurora encryption omitted].storage_encrypted",
             "AWS RDS task storage_encrypted=unknown (not declared; no Ansible value inferred). Task execution, effective encryption, data scope, key approval, integrity protection, and physical safeguards are not established."),
            ("positive.yaml", 13, "rds_cluster[Aurora encryption uses a variable].storage_encrypted",
             "AWS RDS task storage_encrypted=unknown (expression or template). Task execution, effective encryption, data scope, key approval, integrity protection, and physical safeguards are not established."),
            ("positive.yaml", 19, "rds_instance[Explicit false encryption].storage_encrypted",
             "AWS RDS task storage_encrypted=false. Task execution, effective encryption, data scope, key approval, integrity protection, and physical safeguards are not established."),
            ("positive.yaml", 25, "amazon.aws.rds_instance[Null encryption declaration].storage_encrypted",
             "AWS RDS task storage_encrypted=unknown (null or non-boolean). Task execution, effective encryption, data scope, key approval, integrity protection, and physical safeguards are not established."),
            ("provider_encryption.yaml", 9, "google.cloud.gcp_sql_instance[Cloud SQL with an explicit CMEK].disk_encryption_configuration.kms_key_name",
             "Google Cloud SQL task disk_encryption_configuration.kms_key_name=projects/example/locations/us/keyRings/db/cryptoKeys/data. Task execution, required key permissions, effective encryption, key approval, and physical safeguards are not established."),
            ("provider_encryption.yaml", 16, "gcp_sql_instance[Cloud SQL with no declared CMEK].disk_encryption_configuration.kms_key_name",
             "Google Cloud SQL task disk_encryption_configuration.kms_key_name=unknown (not declared; no Ansible value or effective key is inferred). Task execution, required key permissions, effective encryption, key approval, and physical safeguards are not established."),
            ("provider_encryption.yaml", 21, "gcp_sql_instance[Cloud SQL CMEK is templated].disk_encryption_configuration.kms_key_name",
             "Google Cloud SQL task disk_encryption_configuration.kms_key_name=unknown (expression or template). Task execution, required key permissions, effective encryption, key approval, and physical safeguards are not established."),
            ("provider_encryption.yaml", 27, "google.cloud.gcp_sql_instance[Cloud SQL CMEK is explicitly null].disk_encryption_configuration.kms_key_name",
             "Google Cloud SQL task disk_encryption_configuration.kms_key_name=unknown (null or unsupported value). Task execution, required key permissions, effective encryption, key approval, and physical safeguards are not established."),
        }

    actual = {
        (Path(item["file_name"]).name, item["line"], item["search_key"], item["actual_value"])
        for item in query["files"]
    }
    assert actual == expected, (actual, expected)
    assert "failed to parse file content" not in log.lower()


def verify_audit_export_query(platform):
    query, log = scan(platform, AUDIT_EXPORT_QUERY)
    assert query["query_id"] == AUDIT_EXPORT_ID[platform]
    assert query["severity"] == "INFO"

    if platform == "Terraform":
        expected = {
            ("positive.tf", 1, "aws_db_instance[postgres_audit].enabled_cloudwatch_logs_exports",
             'AWS RDS enabled_cloudwatch_logs_exports=["postgresql", "upgrade"]. IaC does not establish that audit events are included, an export type is supported for the engine, a separate facility receives it, or delivery meets the required timing.'),
            ("positive.tf", 6, "aws_rds_cluster[aurora_mysql_audit].enabled_cloudwatch_logs_exports",
             'AWS RDS enabled_cloudwatch_logs_exports=["audit", "error", "slowquery"]. IaC does not establish that audit events are included, an export type is supported for the engine, a separate facility receives it, or delivery meets the required timing.'),
            ("positive.tf", 11, "aws_db_instance[unknown_exports].enabled_cloudwatch_logs_exports",
             "AWS RDS enabled_cloudwatch_logs_exports=unknown (expression or template). IaC does not establish that audit events are included, an export type is supported for the engine, a separate facility receives it, or delivery meets the required timing."),
            ("positive.tf", 16, "aws_rds_cluster[omitted_exports].enabled_cloudwatch_logs_exports",
             "AWS RDS enabled_cloudwatch_logs_exports=unknown (not declared; no export is inferred). IaC does not establish that audit events are included, an export type is supported for the engine, a separate facility receives it, or delivery meets the required timing."),
            ("positive.tf", 20, "aws_db_instance[empty_exports].enabled_cloudwatch_logs_exports",
             "AWS RDS enabled_cloudwatch_logs_exports=[]. IaC does not establish that audit events are included, an export type is supported for the engine, a separate facility receives it, or delivery meets the required timing."),
            ("positive.tf", 25, "aws_db_instance[null_exports].enabled_cloudwatch_logs_exports",
             "AWS RDS enabled_cloudwatch_logs_exports=unknown (null or non-list value). IaC does not establish that audit events are included, an export type is supported for the engine, a separate facility receives it, or delivery meets the required timing."),
            ("positive.tf", 30, "aws_rds_cluster[dynamic_exports].enabled_cloudwatch_logs_exports",
             "AWS RDS enabled_cloudwatch_logs_exports=unknown (dynamic enabled_cloudwatch_logs_exports block; evaluated value unavailable). IaC does not establish that audit events are included, an export type is supported for the engine, a separate facility receives it, or delivery meets the required timing."),
        }
    else:
        expected = {
            ("positive.yaml", 2, "amazon.aws.rds_instance[PostgreSQL RDS audit export].enable_cloudwatch_logs_exports",
             "AWS RDS task enable_cloudwatch_logs_exports=[\"postgresql\"]. Task execution, inclusion of audit events, engine-supported export types, a separate facility, delivery timing, and operational health are not established."),
            ("positive.yaml", 9, "rds_cluster[Aurora MySQL exports by alias].cloudwatch_log_exports",
             "AWS RDS task cloudwatch_log_exports=[\"audit\", \"error\"]. Task execution, inclusion of audit events, engine-supported export types, a separate facility, delivery timing, and operational health are not established."),
            ("positive.yaml", 15, "rds_instance[RDS exports contain an expression].enable_cloudwatch_logs_exports",
             "AWS RDS task enable_cloudwatch_logs_exports=unknown (expression or template). Task execution, inclusion of audit events, engine-supported export types, a separate facility, delivery timing, and operational health are not established."),
            ("positive.yaml", 21, "amazon.aws.rds_cluster[Aurora PostgreSQL exports omitted].enable_cloudwatch_logs_exports",
             "AWS RDS task enable_cloudwatch_logs_exports=unknown (not declared; no export is inferred). Task execution, inclusion of audit events, engine-supported export types, a separate facility, delivery timing, and operational health are not established."),
            ("positive.yaml", 26, "amazon.aws.rds_instance[Null exports].enable_cloudwatch_logs_exports",
             "AWS RDS task enable_cloudwatch_logs_exports=unknown (null or non-list value). Task execution, inclusion of audit events, engine-supported export types, a separate facility, delivery timing, and operational health are not established."),
            ("positive.yaml", 32, "amazon.aws.rds_instance[Export list has an unexpected number].enable_cloudwatch_logs_exports",
             "AWS RDS task enable_cloudwatch_logs_exports=unknown (non-literal list value). Task execution, inclusion of audit events, engine-supported export types, a separate facility, delivery timing, and operational health are not established."),
        }

    actual = {
        (Path(item["file_name"]).name, item["line"], item["search_key"], item["actual_value"])
        for item in query["files"]
    }
    assert actual == expected, (actual, expected)
    assert "failed to parse file content" not in log.lower()


def verify_grant_query(platform):
    query, log = scan(platform, GRANT_QUERY)
    assert query["query_id"] == GRANT_QUERY_ID[platform]
    assert query["severity"] == "INFO"

    if platform == "Terraform":
        expected = {
            ("positive.tf", 1, "postgresql_grant[explicit_privileges].privileges",
             'PostgreSQL grant privileges=["SELECT", "UPDATE"]. IaC does not establish approval, effective or inherited access, runtime state, or other database engines.'),
            ("positive.tf", 8, "mysql_grant[mysql_privileges].privileges",
             'MySQL/MariaDB grant privileges=["SELECT", "INSERT"]. IaC does not establish approval, effective or inherited access, runtime state, or other database engines.'),
            ("positive.tf", 15, "postgresql_grant[empty_privileges].privileges",
             "PostgreSQL grant privileges=[]. IaC does not establish approval, effective or inherited access, runtime state, or other database engines."),
            ("positive.tf", 22, "postgresql_grant[expression_privileges].privileges",
             "PostgreSQL grant privileges=unknown (expression or template). IaC does not establish approval, effective or inherited access, runtime state, or other database engines."),
            ("positive.tf", 29, "postgresql_grant[null_privileges].privileges",
             "PostgreSQL grant privileges=unknown (null or unsupported value). IaC does not establish approval, effective or inherited access, runtime state, or other database engines."),
            ("positive.tf", 36, "postgresql_grant[missing_privileges].privileges",
             "PostgreSQL grant privileges=unknown (not declared; defaults and effective grants are not inferred). IaC does not establish approval, effective or inherited access, runtime state, or other database engines."),
            ("positive.tf", 42, "mysql_grant[role_membership].roles",
             'MySQL role grant roles=["reporting"]. IaC does not establish approval, effective or inherited access, runtime state, or other database engines.'),
            ("positive.tf", 48, "postgresql_grant_role[role_membership].grant_role",
             "PostgreSQL role membership member=app_user group=read_only with_admin_option=false. IaC does not establish approval, effective or inherited access, runtime state, or other database engines."),
            ("positive.tf", 53, "postgresql_grant_role[unknown_membership].grant_role",
             "PostgreSQL role membership member=unknown (expression or template) group=admin_group with_admin_option=false. IaC does not establish approval, effective or inherited access, runtime state, or other database engines."),
            ("positive.tf", 58, "postgresql_role[role_membership].roles",
             'PostgreSQL role memberships=["read_only", "monitoring"]. IaC does not establish approval, effective or inherited access, runtime state, or other database engines.'),
            ("positive.tf", 63, "postgresql_role[unknown_role_membership].roles",
             "PostgreSQL role memberships=unknown (expression or template). IaC does not establish approval, effective or inherited access, runtime state, or other database engines."),
            ("role_attributes.tf", 1, "postgresql_role[superuser_enabled].superuser",
             "PostgreSQL role attribute superuser=true. The provider documents false as the omitted-field default; IaC does not establish approval, effective state, or other database products."),
            ("role_attributes.tf", 6, "postgresql_role[database_creation_enabled].create_database",
             "PostgreSQL role attribute create_database=true. The provider documents false as the omitted-field default; IaC does not establish approval, effective state, or other database products."),
            ("role_attributes.tf", 11, "postgresql_role[unknown_role_creation].create_role",
             "PostgreSQL role attribute create_role=unknown (expression or template). The provider documents false as the omitted-field default; IaC does not establish approval, effective state, or other database products."),
            ("role_attributes.tf", 16, "postgresql_role[null_superuser].superuser",
             "PostgreSQL role attribute superuser=unknown (null or non-boolean). The provider documents false as the omitted-field default; IaC does not establish approval, effective state, or other database products."),
        }
    else:
        expected = {
            ("positive.yaml", 2, "community.postgresql.postgresql_privs[PostgreSQL privileges by collection FQCN].privs",
             "PostgreSQL task privs=SELECT,UPDATE. Task execution, policy approval, effective or inherited access, and other database engines are not established."),
            ("positive.yaml", 9, "postgresql_privs[PostgreSQL privileges through alias].priv",
             "PostgreSQL task priv=USAGE,CREATE. Task execution, policy approval, effective or inherited access, and other database engines are not established."),
            ("positive.yaml", 16, "ansible.mysql.mysql_user[MySQL privileges with string form].priv",
             "MySQL/MariaDB task priv=app.*:SELECT,INSERT. Task execution, policy approval, effective or inherited access, and other database engines are not established."),
            ("positive.yaml", 22, "mysql_user[MySQL privileges with supported dictionary form].priv",
             "MySQL/MariaDB task priv=structured privilege dictionary declared (see source task). Task execution, policy approval, effective or inherited access, and other database engines are not established."),
            ("positive.yaml", 28, "community.postgresql.postgresql_privs[PostgreSQL privileges are unknown when omitted].priv",
             "PostgreSQL task priv=unknown (not declared; no Ansible value is inferred). Task execution, policy approval, effective or inherited access, and other database engines are not established."),
            ("positive.yaml", 33, "ansible.mysql.mysql_user[MySQL privileges are explicitly null].priv",
             "MySQL/MariaDB task priv=unknown (null or unsupported value). Task execution, policy approval, effective or inherited access, and other database engines are not established."),
            ("positive.yaml", 38, "mysql_user[MySQL privileges use a template].priv",
             "MySQL/MariaDB task priv=unknown (expression or template). Task execution, policy approval, effective or inherited access, and other database engines are not established."),
            ("positive.yaml", 43, "ansible.mysql.mysql_role[MySQL role declaration includes privileges and members].priv",
             'MySQL/MariaDB role task priv=structured privilege dictionary declared (see source task) members=["reporting_user"]. Task execution, policy approval, effective or inherited access, and default-role activation are not established.'),
            ("positive.yaml", 50, "mysql_role[MySQL role membership values are templated].priv",
             "MySQL/MariaDB role task priv=unknown (not declared; no Ansible value is inferred) members=unknown (expression or template). Task execution, policy approval, effective or inherited access, and default-role activation are not established."),
            ("positive.yaml", 69, "community.postgresql.postgresql_membership[PostgreSQL role membership by collection FQCN].target_roles",
             'PostgreSQL task membership groups=["read_only"] target_roles=["app_user"]. Task execution, policy approval, effective or inherited access, and other database engines are not established.'),
            ("positive.yaml", 74, "postgresql_membership[PostgreSQL membership through aliases].target_role",
             "PostgreSQL task membership groups=operators target_roles=administrator. Task execution, policy approval, effective or inherited access, and other database engines are not established."),
            ("positive.yaml", 79, "community.postgresql.postgresql_membership[PostgreSQL membership groups are templated].target_roles",
             'PostgreSQL task membership groups=unknown (expression or template) target_roles=["app_user"]. Task execution, policy approval, effective or inherited access, and other database engines are not established.'),
            ("role_flags.yaml", 2, "community.postgresql.postgresql_user[PostgreSQL role flags explicitly set].role_attr_flags",
             "PostgreSQL task role_attr_flags=CREATEDB,CREATEROLE,NOSUPERUSER. Task execution, approval, effective role attributes, and other database products are not established."),
            ("role_flags.yaml", 7, "postgresql_user[PostgreSQL role flags use a template].role_attr_flags",
             "PostgreSQL task role_attr_flags=unknown (expression or template). Task execution, approval, effective role attributes, and other database products are not established."),
            ("role_flags.yaml", 12, "community.postgresql.postgresql_user[PostgreSQL role flags are null].role_attr_flags",
             "PostgreSQL task role_attr_flags=unknown (null or unsupported value). Task execution, approval, effective role attributes, and other database products are not established."),
        }

    actual = {
        (
            Path(item["file_name"]).name,
            item["line"],
            item["search_key"],
            item["actual_value"],
        )
        for item in query["files"]
    }
    assert actual == expected, (actual, expected)
    assert "failed to parse file content" not in log.lower()


def verify_authentication_query(platform):
    query, log = scan(platform, AUTHENTICATION_QUERY)
    assert query["query_id"] == AUTHENTICATION_QUERY_ID[platform]
    assert query["severity"] == "INFO"

    if platform == "Terraform":
        expected = {
            ("iam_authentication.tf", 1, "aws_db_instance[iam_auth_enabled].iam_database_authentication_enabled",
             "AWS RDS iam_database_authentication_enabled=true. This option does not establish authentication for every principal, approved account management, or that DBMS-managed/password authentication is disabled."),
            ("iam_authentication.tf", 5, "aws_rds_cluster[iam_auth_disabled].iam_database_authentication_enabled",
             "AWS RDS iam_database_authentication_enabled=false. This option does not establish authentication for every principal, approved account management, or that DBMS-managed/password authentication is disabled."),
            ("iam_authentication.tf", 9, "aws_db_instance[iam_auth_omitted].iam_database_authentication_enabled",
             "AWS RDS iam_database_authentication_enabled=unknown (not declared; AWS documents IAM authentication disabled by default on creation; existing state is not inferred). This option does not establish authentication for every principal, approved account management, or that DBMS-managed/password authentication is disabled."),
            ("iam_authentication.tf", 13, "aws_rds_cluster[iam_auth_unknown].iam_database_authentication_enabled",
             "AWS RDS iam_database_authentication_enabled=unknown (expression or template). This option does not establish authentication for every principal, approved account management, or that DBMS-managed/password authentication is disabled."),
            ("iam_authentication.tf", 17, "aws_db_instance[iam_auth_null].iam_database_authentication_enabled",
             "AWS RDS iam_database_authentication_enabled=unknown (null or non-boolean). This option does not establish authentication for every principal, approved account management, or that DBMS-managed/password authentication is disabled."),
        }
    else:
        expected = {
            ("iam_authentication.yaml", 2, "amazon.aws.rds_instance[RDS instance explicitly allows IAM database authentication].enable_iam_database_authentication",
             "AWS RDS task enable_iam_database_authentication=true. Task execution, authentication for every principal, approved account management, or disabling DBMS-managed/password authentication are not established."),
            ("iam_authentication.yaml", 7, "rds_cluster[RDS cluster explicitly disables IAM database authentication].enable_iam_database_authentication",
             "AWS RDS task enable_iam_database_authentication=false. Task execution, authentication for every principal, approved account management, or disabling DBMS-managed/password authentication are not established."),
            ("iam_authentication.yaml", 12, "rds_instance[RDS instance leaves IAM authentication unspecified].enable_iam_database_authentication",
             "AWS RDS task enable_iam_database_authentication=unknown (not declared; Ansible documents IAM authentication disabled by default on creation; existing state is not inferred). Task execution, authentication for every principal, approved account management, or disabling DBMS-managed/password authentication are not established."),
            ("iam_authentication.yaml", 16, "amazon.aws.rds_cluster[RDS cluster IAM authentication is templated].enable_iam_database_authentication",
             "AWS RDS task enable_iam_database_authentication=unknown (expression or template). Task execution, authentication for every principal, approved account management, or disabling DBMS-managed/password authentication are not established."),
            ("iam_authentication.yaml", 21, "amazon.aws.rds_instance[RDS instance IAM authentication is null].enable_iam_database_authentication",
             "AWS RDS task enable_iam_database_authentication=unknown (null or non-boolean). Task execution, authentication for every principal, approved account management, or disabling DBMS-managed/password authentication are not established."),
        }

    actual = {
        (
            Path(item["file_name"]).name,
            item["line"],
            item["search_key"],
            item["actual_value"],
        )
        for item in query["files"]
    }
    assert actual == expected, (actual, expected)
    assert "failed to parse file content" not in log.lower()


def verify_owner_query(platform):
    query, log = scan(platform, OWNER_QUERY)
    assert query["query_id"] == OWNER_QUERY_ID[platform]
    assert query["severity"] == "INFO"

    if platform == "Terraform":
        expected = {
            ("positive.tf", 1, "postgresql_database[explicit_database_owner].owner",
             "PostgreSQL database owner=db_owner. IaC does not establish approval, deployed ownership, or owners of every database object."),
            ("positive.tf", 6, "postgresql_schema[explicit_schema_owner].owner",
             "PostgreSQL schema owner=schema_owner. IaC does not establish approval, deployed ownership, or owners of every database object."),
            ("positive.tf", 11, "postgresql_database[unknown_owner].owner",
             "PostgreSQL database owner=unknown (expression or template). IaC does not establish approval, deployed ownership, or owners of every database object."),
            ("positive.tf", 16, "postgresql_schema[null_owner].owner",
             "PostgreSQL schema owner=unknown (null or unsupported value). IaC does not establish approval, deployed ownership, or owners of every database object."),
            ("positive.tf", 21, "postgresql_database[missing_owner].owner",
             "PostgreSQL database owner=unknown (not declared; provider/default execution identity is not inferred). IaC does not establish approval, deployed ownership, or owners of every database object."),
        }
    else:
        expected = {
            ("positive.yaml", 2, "community.postgresql.postgresql_db[PostgreSQL database with an explicit owner].owner",
             "PostgreSQL database task owner=db_owner. Task execution, approval, deployed ownership, or owners of every database object are not established."),
            ("positive.yaml", 7, "postgresql_schema[PostgreSQL schema with an explicit owner by alias].owner",
             "PostgreSQL schema task owner=schema_owner. Task execution, approval, deployed ownership, or owners of every database object are not established."),
            ("positive.yaml", 12, "community.postgresql.postgresql_owner[PostgreSQL owner module changes a table owner].new_owner",
             "PostgreSQL owner task new_owner=table_owner obj_type=table obj_name=app_data reassign_owned_by=unknown (not declared; no Ansible value is inferred). Task execution, approval, and effective ownership are not established."),
            ("positive.yaml", 18, "postgresql_owner[PostgreSQL owner module reassigns objects].new_owner",
             'PostgreSQL owner task new_owner=successor obj_type=unknown (not declared; no Ansible value is inferred) obj_name=unknown (not declared; no Ansible value is inferred) reassign_owned_by=["departing_role"]. Task execution, approval, and effective ownership are not established.'),
            ("positive.yaml", 23, "postgresql_db[PostgreSQL database owner is omitted].owner",
             "PostgreSQL database task owner=unknown (not declared; no Ansible value is inferred). Task execution, approval, deployed ownership, or owners of every database object are not established."),
            ("positive.yaml", 27, "community.postgresql.postgresql_db[PostgreSQL database owner is templated].owner",
             "PostgreSQL database task owner=unknown (expression or template). Task execution, approval, deployed ownership, or owners of every database object are not established."),
            ("positive.yaml", 32, "community.postgresql.postgresql_schema[PostgreSQL schema owner is null].owner",
             "PostgreSQL schema task owner=unknown (null or unsupported value). Task execution, approval, deployed ownership, or owners of every database object are not established."),
        }

    actual = {
        (
            Path(item["file_name"]).name,
            item["line"],
            item["search_key"],
            item["actual_value"],
        )
        for item in query["files"]
    }
    assert actual == expected, (actual, expected)
    assert "failed to parse file content" not in log.lower()


def verify_ddl_query(platform):
    query, log = scan(platform, DDL_QUERY)
    assert query["query_id"] == DDL_QUERY_ID[platform]
    assert query["severity"] == "INFO"
    if platform == "Terraform":
        expected = {
            ("positive.tf", 1, "postgresql_grant[schema_create].privileges",
             'PostgreSQL grant declared privileges=["CREATE"] include a DDL-capable or broad privilege token. IaC does not establish approval, effective or inherited access, runtime state, or all DDL-capable privileges.'),
            ("positive.tf", 15, "postgresql_grant[broad_all].privileges",
             'PostgreSQL grant declared privileges=["ALL"] include a DDL-capable or broad privilege token. IaC does not establish approval, effective or inherited access, runtime state, or all DDL-capable privileges.'),
            ("positive.tf", 22, "postgresql_grant[unknown_privileges].privileges",
             "PostgreSQL grant unknown (expression or template). IaC does not establish approval, effective or inherited access, runtime state, or all DDL-capable privileges."),
            ("positive.tf", 29, "mysql_grant[routine_ddl].privileges",
             'MySQL/MariaDB grant declared privileges=["CREATE ROUTINE", "ALTER ROUTINE"] include a DDL-capable or broad privilege token. IaC does not establish approval, effective or inherited access, runtime state, or all DDL-capable privileges.'),
            ("positive.tf", 43, "mysql_grant[null_privileges].privileges",
             "MySQL/MariaDB grant unknown (null or unsupported value). IaC does not establish approval, effective or inherited access, runtime state, or all DDL-capable privileges."),
            ("positive.tf", 50, "mysql_grant[role_assignment].roles",
             'MySQL role assignment roles=["reporting"]; DDL capabilities of those roles are unknown. IaC does not establish effective membership or approval.'),
            ("positive.tf", 57, "mysql_grant[unknown_role_assignment].roles",
             "MySQL role assignment unknown (expression or template). IaC does not establish effective membership or approval."),
            ("positive.tf", 64, "mysql_grant[null_role_assignment].roles",
             "MySQL role assignment unknown (null or unsupported role-list value). IaC does not establish effective membership or approval."),
            ("positive.tf", 71, "mysql_grant[missing_privileges].privileges",
             "MySQL/MariaDB grant unknown (not declared; a role-based grant or provider default is not evaluated). IaC does not establish approval, effective or inherited access, runtime state, or all DDL-capable privileges."),
            ("schema_policy.tf", 1, "postgresql_schema[create_policy].policy.create",
             "PostgreSQL schema policy declares create=true. The recipient, effective scope, approval, and deployed privileges are not established."),
            ("schema_policy.tf", 11, "postgresql_schema[grant_create_policy].policy.create_with_grant",
             "PostgreSQL schema policy declares create_with_grant=true. The recipient, effective scope, approval, and deployed privileges are not established."),
            ("schema_policy.tf", 21, "postgresql_schema[unknown_create_policy].policy.create",
             "PostgreSQL schema policy create=unknown (null, expression, or unsupported value). The recipient, effective scope, approval, and deployed privileges are not established."),
            ("schema_policy.tf", 31, "postgresql_schema[null_create_policy].policy.create",
             "PostgreSQL schema policy create=unknown (null, expression, or unsupported value). The recipient, effective scope, approval, and deployed privileges are not established."),
            ("schema_policy.tf", 51, "postgresql_schema[dynamic_policy].policy",
             "PostgreSQL schema policy is unknown (dynamic policy block; evaluated permissions are unavailable). The recipient, effective scope, approval, and deployed privileges are not established."),
            ("schema_policy.tf", 65, "postgresql_schema[multiple_policy_blocks].policy.create",
             "PostgreSQL schema policy declares create=true. The recipient, effective scope, approval, and deployed privileges are not established."),
            ("schema_policy.tf", 65, "postgresql_schema[multiple_policy_blocks].policy.create_with_grant",
             "PostgreSQL schema policy declares create_with_grant=true. The recipient, effective scope, approval, and deployed privileges are not established."),
        }
    else:
        expected = {
            ("positive.yaml", 2, "community.postgresql.postgresql_privs[PostgreSQL schema creation privilege].privs",
             "PostgreSQL task privs=declared privileges=CREATE include a DDL-capable or broad privilege token. Task execution, approval, effective or inherited access, and all DDL-capable privileges are not established."),
            ("positive.yaml", 16, "community.postgresql.postgresql_privs[PostgreSQL privilege expression is unknown].privs",
             "PostgreSQL task privs=unknown (expression or template). Task execution, approval, effective or inherited access, and all DDL-capable privileges are not established."),
            ("positive.yaml", 23, "ansible.mysql.mysql_user[MySQL user receives table-alter privileges].priv",
             "MySQL user task declared privileges=app.*:ALTER,CREATE VIEW include a DDL-capable or broad privilege token. Task execution, approval, effective or inherited access, and all DDL-capable privileges are not established."),
            ("positive.yaml", 33, "ansible.mysql.mysql_user[MySQL user privilege is null].priv",
             "MySQL user task unknown (null or unsupported value). Task execution, approval, effective or inherited access, and all DDL-capable privileges are not established."),
            ("positive.yaml", 38, "ansible.mysql.mysql_role[MySQL role receives routine-creation privilege].priv",
             "MySQL role task structured privilege mapping contains a DDL-capable or broad privilege token. Task execution, approval, effective or inherited access, default-role activation, and all DDL-capable privileges are not established."),
            ("positive.yaml", 45, "mysql_role[MySQL role has a templated privilege map].priv",
             "MySQL role task unknown (structured privilege contains an expression or unsupported value). Task execution, approval, effective or inherited access, default-role activation, and all DDL-capable privileges are not established."),
            ("positive.yaml", 51, "mysql_role[MySQL role membership without declared privileges].priv",
             "MySQL role task unknown (not declared; membership or other privilege source is not inferred). Task execution, approval, effective or inherited access, default-role activation, and all DDL-capable privileges are not established."),
        }
    actual = {
        (
            Path(item["file_name"]).name,
            item["line"],
            item["search_key"],
            item["actual_value"],
        )
        for item in query["files"]
    }
    assert actual == expected, (actual, expected)
    assert "failed to parse file content" not in log.lower()


def main():
    verify_version_query("Terraform")
    verify_version_query("Ansible")
    verify_session_limit_query("Terraform")
    verify_session_limit_query("Ansible")
    verify_mysql_session_limit_query()
    verify_mysql_terraform_session_limit_query()
    verify_mysql_password_policy_query()
    verify_postgresql_audit_class_query()
    verify_cloud_sql_terraform_audit_query()
    verify_encryption_query("Terraform")
    verify_encryption_query("Ansible")
    verify_audit_export_query("Terraform")
    verify_audit_export_query("Ansible")
    verify_grant_query("Terraform")
    verify_grant_query("Ansible")
    verify_authentication_query("Terraform")
    verify_authentication_query("Ansible")
    verify_owner_query("Terraform")
    verify_owner_query("Ansible")
    verify_ddl_query("Terraform")
    verify_ddl_query("Ansible")
    print("Database SRG version, session-limit, encryption, audit-export, grant, authentication, owner, and DDL fixtures passed")


if __name__ == "__main__":
    main()
