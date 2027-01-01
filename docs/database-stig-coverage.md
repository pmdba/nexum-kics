# Database Security Requirements Guide V4R6 coverage

Assessment started: 2026-12-31.

The official Database Security Requirements Guide V4R6 archive was retrieved
from the [Cyber Exchange STIG download catalog](https://www.cyber.mil/stigs/downloads)
using the exact URL recorded in [`source-manifest.json`](source-manifest.json).
The archive SHA-256 is
`bdf25263c41554ff276b7aa0704850ec442bdefd6283ddc5ab2c9ad7b3330bb0`;
the embedded `U_Database_SRG_V4R6_Manual-xccdf.xml` SHA-256 is
`e10f071573d6a9259e5467d8cea8945d79a43e5fc3a88372027aa5b4d3fda545`.
The benchmark status is `accepted`; the archive labels the release as
`Release: 6 Benchmark Date: 30 Sep 2026`. All 142 XCCDF rule IDs, rule
versions, severities, titles, checks, and fixes are reconciled in the
[complete inventory](database-stig-inventory.csv). Source locators include
the XCCDF Rule ID and line number.

## Scope and source meaning

This is the generic DBMS SRG (`Benchmark id="Database_Generic"`), not an
engine-specific benchmark. Its 142 requirements do not name PostgreSQL,
MySQL/MariaDB, Microsoft SQL Server, Oracle, or DB2; nor do they identify a
cloud, deployment model, operating system, database version, or IaC provider.
The inventory preserves each rule separately, including overlapping audit,
authentication, crypto, access-control, and data-at-rest requirements.
Product/engine-specific provider and collection schemas below are candidate
representations only, not claims that the SRG applies to every such product.

The STIG checks repeatedly require evidence from DBMS settings, live audit
records, policy, approvals, system documentation, or observed operations.
The fix/check text therefore does not imply that a cloud service property or
an Ansible task represents the effective database configuration. No
infrastructure is deployed and no database is queried.

## KICS runtime and parser evidence

The installed standard image is the requested Linux AMD64 image
`checkmarx/kics@sha256:8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816`.
Its repository digest and image ID match, and `kics version` reports
`Keeping Infrastructure as Code Secure v2.2.3`. Its bundled query and library
directories are `/app/bin/assets/queries` and `/app/bin/assets/libraries`;
the Terraform and Ansible libraries are separate. A probe of the actual
parser produced Terraform resources under `document[].resource[TYPE][NAME]`
and Ansible tasks under `document[].playbooks[].MODULE`; an invalid
single-line Terraform block was rejected, while the Ansible task parsed.
The CLI documents `--queries-path` as the query directory and
`--ignore-on-exit results` as ignoring findings only (not engine errors).
Scans must inspect the JSON report and KICS parsing/query-failure summaries,
not only process status. These behaviors are exercised by the database test
and custom-query-tree test.

## Verified provider and collection surfaces

Versions and versioned documentation links were checked on 2026-12-31. The
listed resources cover different managed products; they are not interchangeable
or universal DBMS configuration surfaces.

| Provider/collection | Version | Product and exact surface assessed | Versioned schema/source |
|---|---:|---|---|
| `hashicorp/aws` | 6.75.0 | RDS/Aurora: `aws_db_instance` and `aws_rds_cluster`; `engine`, `engine_version`, `storage_encrypted`, and `iam_database_authentication_enabled`. AWS RDS supports engine-specific releases (including PostgreSQL, MySQL/MariaDB, Oracle, SQL Server, Db2, and Aurora); IAM DB authentication supports only documented engine/version/region combinations. | [RDS instance](https://registry.terraform.io/providers/hashicorp/aws/6.75.0/docs/resources/db_instance), [RDS cluster](https://registry.terraform.io/providers/hashicorp/aws/6.75.0/docs/resources/rds_cluster), [version-pinned instance source](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/db_instance.html.markdown), [version-pinned cluster source](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/rds_cluster.html.markdown) |
| `amazon.aws` | 12.1.0 | RDS instance and cluster: `amazon.aws.rds_instance` / `amazon.aws.rds_cluster`; `engine`, `engine_version`, `storage_encrypted`, `enable_iam_database_authentication`, and engine-dependent CloudWatch log exports. The modules document IAM authentication disabled by default on creation. | [RDS instance](https://docs.ansible.com/projects/ansible/latest/collections/amazon/aws/rds_instance_module.html), [RDS cluster](https://docs.ansible.com/projects/ansible/latest/collections/amazon/aws/rds_cluster_module.html) |
| `hashicorp/azurerm` | 5.16.0 | Azure SQL Database: `azurerm_mssql_database.transparent_data_encryption_enabled` (provider documentation default `true`) and optional TDE Key Vault key ID. Azure SQL server minimum TLS is a separate setting. PostgreSQL Flexible Server uses its own `azurerm_postgresql_flexible_server.version`; it is not an Azure SQL Server engine version. | [MSSQL database](https://registry.terraform.io/providers/hashicorp/azurerm/5.16.0/docs/resources/mssql_database), [version-pinned resource source](https://github.com/hashicorp/terraform-provider-azurerm/blob/v5.16.0/website/docs/r/mssql_database.html.markdown), [PostgreSQL Flexible Server](https://registry.terraform.io/providers/hashicorp/azurerm/5.16.0/docs/resources/postgresql_flexible_server), [SQL server](https://registry.terraform.io/providers/hashicorp/azurerm/5.16.0/docs/resources/mssql_server) |
| `azure.azcollection` | 4.3.0 | Azure SQL database module `azure.azcollection.azure_rm_sqldatabase` was inspected; its documented parameters do not expose a TDE setting. SQL server and PostgreSQL Flexible Server modules have distinct product-specific properties. | [SQL database module](https://docs.ansible.com/projects/ansible/latest/collections/azure/azcollection/azure_rm_sqldatabase_module.html), [SQL server module](https://docs.ansible.com/projects/ansible/latest/collections/azure/azcollection/azure_rm_sqlserver_module.html), [PostgreSQL Flexible Server module](https://docs.ansible.com/projects/ansible/latest/collections/azure/azcollection/azure_rm_postgresqlflexibleserver_module.html) |
| `hashicorp/google` | 8.12.0 | Cloud SQL for MySQL, PostgreSQL, and SQL Server: `google_sql_database_instance.database_version`, optional CMEK `encryption_key_name`, and nested connection/logging settings. CMEK configuration requires manual service-account/key permissions; its absence is not a finding of absent at-rest encryption. | [Cloud SQL instance](https://registry.terraform.io/providers/hashicorp/google/8.12.0/docs/resources/sql_database_instance), [version-pinned provider source](https://github.com/hashicorp/terraform-provider-google/blob/v8.12.0/website/docs/r/sql_database_instance.html.markdown) |
| `google.cloud` | 1.16.0 | Cloud SQL: `google.cloud.gcp_sql_instance`; `database_version`, settings and `disk_encryption_configuration.kms_key_name`. The collection documents a MySQL default for `database_version`; omission is not an explicit selected version. | [Module documentation](https://docs.ansible.com/projects/ansible/latest/collections/google/cloud/gcp_sql_instance_module.html) |
| `oracle/oci` | 10.1.0 | Oracle Autonomous Database: `oci_database_autonomous_database.db_version` and `is_mtls_connection_required`; Oracle DB System is a distinct resource and product shape. | [Autonomous Database](https://registry.terraform.io/providers/oracle/oci/10.1.0/docs/resources/database_autonomous_database), [DB System](https://registry.terraform.io/providers/oracle/oci/10.1.0/docs/resources/database_db_system) |
| `oracle.oci` | 5.5.0 | Oracle Autonomous Database: `oracle.oci.oci_database_autonomous_database`; `db_version` and `is_mtls_connection_required`. | [Module documentation](https://docs.oracle.com/en-us/iaas/tools/oci-ansible-collection/5.5.0/collections/oracle/oci/oci_database_autonomous_database_module.html) |
| `cyrilgdn/postgresql` | 1.27.0 | PostgreSQL internal objects: `postgresql_role.superuser/create_database/create_role/roles`, `postgresql_grant`, `postgresql_grant_role`, `postgresql_database`, and `postgresql_schema.policy.create/create_with_grant`. These declare role/privilege/owner values, not organization approval or effective state. The role boolean fields document `false` defaults; the schema policy fields are optional declarations. | [Provider](https://registry.terraform.io/providers/cyrilgdn/postgresql/1.27.0), [grant](https://registry.terraform.io/providers/cyrilgdn/postgresql/1.27.0/docs/resources/postgresql_grant), [role grant](https://registry.terraform.io/providers/cyrilgdn/postgresql/1.27.0/docs/resources/postgresql_grant_role), [database](https://registry.terraform.io/providers/cyrilgdn/postgresql/1.27.0/docs/resources/postgresql_database), [schema](https://registry.terraform.io/providers/cyrilgdn/postgresql/1.27.0/docs/resources/postgresql_schema), [role](https://registry.terraform.io/providers/cyrilgdn/postgresql/1.27.0/docs/resources/postgresql_role) |
| `community.postgresql` | 5.1.3 | PostgreSQL internal configuration and access modules include `postgresql_alter_system`, `postgresql_user.role_attr_flags`, `postgresql_privs`, `postgresql_membership`, `postgresql_owner`, `postgresql_db`, `postgresql_schema`, and `postgresql_pg_hba`. `role_attr_flags` documents an empty-string default and PostgreSQL role flags such as `CREATEDB`, `CREATEROLE`, and `SUPERUSER`. The former `postgresql_set` module was removed in 5.0.0 and is not treated as current. | [Collection index](https://docs.ansible.com/projects/ansible/latest/collections/community/postgresql/index.html), [user module](https://docs.ansible.com/projects/ansible/latest/collections/community/postgresql/postgresql_user_module.html), [privileges module](https://docs.ansible.com/projects/ansible/latest/collections/community/postgresql/postgresql_privs_module.html), [membership module](https://docs.ansible.com/projects/ansible/latest/collections/community/postgresql/postgresql_membership_module.html), [owner module](https://docs.ansible.com/projects/ansible/latest/collections/community/postgresql/postgresql_owner_module.html), [database module](https://docs.ansible.com/projects/ansible/latest/collections/community/postgresql/postgresql_db_module.html), [schema module](https://docs.ansible.com/projects/ansible/latest/collections/community/postgresql/postgresql_schema_module.html), [alter-system module](https://docs.ansible.com/projects/ansible/latest/collections/community/postgresql/postgresql_alter_system_module.html) |
| `petoju/mysql` | 3.0.106 | MySQL/MariaDB internal objects: `mysql_user` and `mysql_grant`; grant `roles` applies only to MySQL 8+ and conflicts with `privileges`. This is an engine-specific model, not a generic DBMS authorization schema. | [Provider](https://registry.terraform.io/providers/petoju/mysql/3.0.106), [grant](https://registry.terraform.io/providers/petoju/mysql/3.0.106/docs/resources/grant), [user](https://registry.terraform.io/providers/petoju/mysql/3.0.106/docs/resources/user) |
| `ansible.mysql` | 5.2.1 | MySQL/MariaDB: `mysql_user`, `mysql_role`, `mysql_variables`, and password-policy modules. `mysql_role` exposes privilege/member declarations and documents role support for MySQL 8+ and MariaDB 10.0.5+; its default-role activation behavior is not inferred by the queries. `mysql_variables` is engine-specific and not equivalent to PostgreSQL or managed-cloud settings. | [Collection index](https://docs.ansible.com/projects/ansible/latest/collections/ansible/mysql/index.html), [role module](https://docs.ansible.com/projects/ansible/latest/collections/ansible/mysql/mysql_role_module.html), [variables module](https://docs.ansible.com/projects/ansible/latest/collections/ansible/mysql/mysql_variables_module.html) |

Database provider/collection version retrieval date: 2026-12-31. The database
benchmark itself specifies no engine version or authoritative lifecycle
allowlist. Other Terraform providers and Ansible database modules are not
silently treated as covered by this list; the mapping register identifies
where assessment remains incomplete.

The DDL privilege candidate filter for V-206548 is based on PostgreSQL 19
`GRANT`/privilege documentation and MySQL 8.4 `GRANT` documentation, retrieved
2026-12-31. The generic SRG selects neither engine nor version; the query
therefore reports only declared token candidates and does not claim that a
particular deployment uses either engine. MariaDB-specific privilege semantics
are not asserted.

## Query mapping and assessment

| Control(s) | Source-backed observation candidate | Status |
|---|---|---|
| V-278969 | A declared managed-database engine/version is inventoried for AWS RDS instances/clusters, Azure PostgreSQL Flexible Server, Google Cloud SQL, and OCI Autonomous Database. Unknown/inherited values are reported unknown; vendor lifecycle is external. | Implemented INFO in Terraform and Ansible; cluster coverage was added after verifying `amazon.aws.rds_cluster.engine_version`. |
| V-206570, V-206604, V-206605 | AWS RDS `storage_encrypted`; Azure SQL `transparent_data_encryption_enabled`; Google Cloud SQL `encryption_key_name` (Terraform) and `disk_encryption_configuration.kms_key_name` (Ansible). The three source controls remain separate mappings, but share a declaration-only observation. | Implemented INFO across the verified AWS/Azure/GCP surfaces above. AzureRM documents TDE default `true`; Google CMEK requires external key/IAM setup and is not the same as proving default service encryption. The properties do not establish DBMS/table/field protection, integrity, classified-data scope, physical protection, key approval, or effective state. The verified Azure Ansible SQL database module exposes no TDE argument; other providers, modules and self-hosted products remain unverified. |
| V-206642 | AWS RDS `enabled_cloudwatch_logs_exports` in Terraform and `enable_cloudwatch_logs_exports` (including documented alias) in Ansible instance/cluster tasks. | Implemented INFO log-export observation only; neither audit-event inclusion nor a separate facility, required timing, or delivery is established. Other provider/module surfaces remain unverified. |
| V-206519 | PostgreSQL `postgresql_role.connection_limit` and `community.postgresql.postgresql_user.conn_limit`; MySQL `mysql_user.max_user_connections`, `ansible.mysql.mysql_user.resource_limits.MAX_USER_CONNECTIONS`, and `ansible.mysql.mysql_variables` for `max_user_connections`. | Implemented INFO for these declarations only. The organization-defined limit and effective state are external; MySQL zero falls back to the global setting. SQL Server, Oracle, Db2, and other engine equivalents remain unverified. |
| V-206520 | AWS RDS Terraform `aws_db_instance.iam_database_authentication_enabled` / `aws_rds_cluster.iam_database_authentication_enabled` and Ansible `rds_instance.enable_iam_database_authentication` / `rds_cluster.enable_iam_database_authentication`. | Implemented INFO only as a review of the optional AWS IAM DB-authentication setting. It does not show that all users, groups, roles, and principals use an organization-level mechanism, that accounts are approved, or that DBMS-managed/password authentication is disabled. Supported engines, versions, regions, per-user IAM mappings, and task execution remain external. Other provider/module auth representations remain unverified. |
| V-206521 | PostgreSQL and MySQL direct privilege declarations and role memberships: Terraform `postgresql_grant`, `postgresql_role.roles`, `postgresql_grant_role`, `mysql_grant`; Ansible `postgresql_privs`, `postgresql_membership`, `postgresql_user.role_attr_flags`, `mysql_user`, and `mysql_role`. The PostgreSQL role booleans `superuser`, `create_database`, and `create_role` are also assessed. | Implemented INFO declaration review. PostgreSQL role booleans are reported when explicitly true or unknown; omitted fields use the provider's documented false default and are not reported. Ansible role flags are reported when non-empty or unknown; the documented empty default is not reported. Missing, null, and expression values remain unknown where assessed; Ansible absent-state grant/user tasks are excluded. Approval, effective/inherited access, runtime state, and other products are not inferred. |
| V-206523, V-206527, V-206616, V-206624 | Ansible `community.postgresql.postgresql_alter_system` `pgaudit.log` and explicitly identified Cloud SQL PostgreSQL Terraform/Ansible audit flag declarations. pgAudit's `ROLE` class includes `GRANT`/`REVOKE`. | Implemented INFO only; required event coverage, extension loading, startup activation, audit records, task execution and durability remain external. |
| V-206547 | PostgreSQL Terraform database/schema `owner`; Ansible `postgresql_db.owner`, `postgresql_schema.owner`, and `postgresql_owner.new_owner` with object/reassignment scope. | Implemented INFO declaration review. Approved owner identities, task execution, deployed ownership, and every database object's current owner remain unobservable; non-PostgreSQL representations are not verified. |
| V-206548 | PostgreSQL `CREATE`, `TRIGGER`, and `ALL` grant tokens; PostgreSQL Terraform `postgresql_schema.policy.create/create_with_grant`; MySQL 8.4 DDL/broad privilege tokens in Terraform and Ansible grants; MySQL role assignments are surfaced as unknown DDL capability when their privileges are not in the same declaration. | Implemented partial INFO candidate filter. Nested schema policy blocks report explicit true and unknown/dynamic values; false and omitted policy flags are not reported. It does not evaluate PostgreSQL role membership, effective privileges, authorized identities, MariaDB/version-specific semantics, or every possible DDL path. Ansible `postgresql_schema` documents ownership but no equivalent privilege-policy field was verified. The shared V-206521 query also lists general privilege/membership declarations. |
| V-206555 | Ansible `ansible.mysql.mysql_variables` tasks for `default_password_lifetime` and `password_history`, plus `ansible.mysql.mysql_user.password_expire/password_expire_interval`. | Implemented INFO for global and account declarations only; engine/version, password applicability, complexity, minimum age, and effective state are not established. |
| Other controls | The source contains numerous engine-internal audit events, session behavior, password policy, FIPS validation, crypto protection, runtime logging, and organizational-policy requirements. The generic XCCDF does not supply engine-specific parameter names, thresholds, allowlists, or approval evidence. | Individual controls remain classified and assessed in the mapping CSV; unsupported, manual/runtime, and unverified portions are not reported as compliant. |

The inventory and mapping are complete for source enumeration, but
representation coverage is not complete. Query findings are review signals;
neither a finding nor its absence determines STIG compliance.

### V-206519 MySQL/MariaDB implementation details

The version-pinned [`ansible.mysql` 5.2.1 `mysql_user` source](https://github.com/ansible-collections/ansible.mysql/blob/5.2.1/plugins/modules/mysql_user.py)
documents `resource_limits.MAX_USER_CONNECTIONS` for MySQL 5.6+ and MariaDB
10.2+, used with `state=present` (the default). It is distinct from the
per-hour connection limit. The MySQL 8.4 account-resource documentation
describes zero as falling back to the global `max_user_connections` value;
the global value and deployed state are not established by this task.
Source: [MySQL 8.4 account resource limits](https://docs.oracle.com/cd/E17952_01/mysql-8.4-en/user-resources.html);
sources retrieved 2026-12-31.

Implemented predicate: select only `ansible.mysql.mysql_user` and its short
module name, excluding explicit `state=absent`; report a declared numeric
`MAX_USER_CONNECTIONS` or an unknown observation when it, its parent, or
its task state is missing, null, templated, or otherwise not statically
interpretable. Distinguish an unknown state from a known present state.
Fixtures test full and short names, zero, positive, missing, null, template,
unrelated module, absent state, and multiple tasks with the pinned KICS parser. The
signal does not establish a required threshold, whether the task executes,
the value of any global fallback, the engine version, account applicability,
or the effective limit.

V-206519 Terraform representation, source verified 2026-12-31:
[`petoju/mysql` 3.0.106 `mysql_user.max_user_connections`](https://github.com/petoju/terraform-provider-mysql/blob/3.0.106/website/docs/r/user.html.markdown)
declares a simultaneous account connection limit. Its provider documentation
describes a zero default as unlimited, whereas the MySQL 8.4 server reference
above states zero falls back to the global setting; report zero as declared,
not as an effective unlimited limit. Implemented INFO predicate selects only
`mysql_user`, reports explicit numeric or unknown missing/null/expression/
dynamic values, and does not infer a login-capable authentication plugin,
engine, global value, or effective state. Parser fixtures cover explicit,
zero, missing, null, expression, dynamic and unrelated resources.

Additional V-206519 representation, verified 2026-12-31: the pinned
[`ansible.mysql` 5.2.1 `mysql_variables` module](https://github.com/ansible-collections/ansible.mysql/blob/5.2.1/plugins/modules/mysql_variables.py)
selects a named MySQL/MariaDB global variable with `variable` and optional
`value`. The documented `mode` defaults to `global`, which changes runtime
but does not survive restart; `persist` and `persist_only` have different
timing and version constraints. A task without `value` queries rather than
sets the variable. The MySQL 8.4 account-resource documentation above
identifies `max_user_connections` as the fallback when an account limit is
zero; an explicit nonzero account limit can override it. Implemented INFO
predicate: select literal `variable: max_user_connections` only; report the
declared value and mode or unknown/read-only state. Templated variable names
cannot be safely selected. Fixtures cover setting, zero, mode, read-only,
null, expression, unrelated variable, and aliases. The predicate must not
join tasks to accounts or infer execution, persistence, server identity, or
an effective account threshold.

### V-206555 MySQL global password-policy observations

The official check specifies lifetime and password-history requirements as
well as complexity and account-type distinctions. [MySQL 8.4 password
management](https://docs.oracle.com/cd/E17952_01/mysql-8.4-en/password-management.html)
documents `default_password_lifetime` and `password_history` global settings;
individual accounts may override both, and password management for externally
authenticated accounts can be external. The MySQL 8.4 default lifetime is
zero, but neither a service default nor the engine version is inferred from
an Ansible task. The pinned `ansible.mysql` 5.2.1 `mysql_variables` source
linked above supplies `variable`, optional `value`, and `mode`.

Implemented INFO predicate: select only those two literal global variable names,
report declared value and mode or unknown/read-only state, and do not claim
the task's server engine or account applicability. Exclude unknown variable
names and unrelated variables. Test numeric, string, zero, mode, omission,
null, templating, aliases, and unrelated tasks using the pinned parser. Task
execution, account-specific overrides, inherited external policies, password
complexity, minimum age, interactive status, and effective DBMS state remain
unobservable. Terraform and other collection representations are unverified.
The implemented per-account representation `ansible.mysql.mysql_user`
exposes `password_expire` (`never`, `default`, `interval`, `now`) and
`password_expire_interval` for per-account settings, as documented in the
[5.2.1 module source](https://github.com/ansible-collections/ansible.mysql/blob/5.2.1/plugins/modules/mysql_user.py).
has pinned-parser fixtures for explicit and unknown values and state; effective
policy and task execution remain unobservable.

V-206555 per-account implementation (sources rechecked 2026-12-31): reuse the
existing INFO query for `ansible.mysql.mysql_user` and its short name. Report
`password_expire` and `password_expire_interval` as declarations, separately
from task `state`; exclude explicit `state: absent`, and mark an unknown state,
missing or null expiration fields, and Jinja expressions unknown. An interval
is meaningful only with `password_expire: interval`; no effective behavior
is inferred from other combinations. Fixtures cover each documented
expiration choice, missing/null/template fields, unknown state, absent and
unrelated tasks, and exact task-level KICS attribution. No password values are
read or reported.

### V-206523 and V-206527 PostgreSQL session-audit review

The official V-206523 check requires organization-defined audit events; the
separate V-206527 check concerns session auditing on startup. The
[pgAudit 19.0 release](https://github.com/pgaudit/pgaudit/releases/tag/19.0),
the latest stable release checked 2026-12-31, targets PostgreSQL 19. Its
[versioned documentation](https://github.com/pgaudit/pgaudit/blob/19.0/README.md)
defines `pgaudit.log` as session-audit statement classes with default `none`,
requires `shared_preload_libraries`, describes extension setup and states
logging is best-effort. The
[`community.postgresql` 5.1.3 alter-system module](https://github.com/ansible-collections/community.postgresql/blob/5.1.3/plugins/modules/postgresql_alter_system.py)
accepts `param` and `value`, including quoted parameter names, and `_RESET`
removes the configuration entry. Module defaults do not prove a deployed
setting, and the extension or its version cannot be inferred from this task.

Implemented INFO query: select only `postgresql_alter_system` tasks whose literal
`param` is `pgaudit.log` or its SQL-double-quoted form. Report a declared
class string, reset intent, or unknown missing/null/template/non-string value.
unknown parameter names are unselected. Fixtures cover both names,
classes, `none`, reset, missing, null, template, unrelated tasks and exact
task-level KICS attribution. Neither query result nor its absence proves
event selection, extension loading, startup activation, successful task
execution, audit records, their durability, or compliance. These controls
retain distinct source mappings; other IaC and product surfaces remain
unverified.

The same pgAudit 19.0 documentation states that its `ROLE` statement class
includes `GRANT` and `REVOKE`. For the distinct V-206616 (privileges added)
and V-206624 (privileges removed) controls, extend the same declaration-only
query and mappings: report the raw class list without guessing effective
`ROLE` inclusion, which may be affected by `ALL` and subtractive entries.
Extension activation, actual grant/revoke audit records and coverage of all
privileges/memberships remain external. V-206618 has a separate applicability
condition about distinguishing modification from addition/deletion; it is
not inferred from this declaration.

Cloud SQL PostgreSQL audit implementation (sources checked 2026-12-31):
[Cloud SQL pgAudit documentation](https://docs.cloud.google.com/sql/docs/postgres/pg-audit)
specifies both `cloudsql.enable_pgaudit` and `pgaudit.log`, plus a separately
created database extension. The [Terraform Google provider 8.12.0](https://github.com/hashicorp/terraform-provider-google/blob/v8.12.0/website/docs/r/sql_database_instance.html.markdown)
models `google_sql_database_instance.settings.database_flags` entries as
`name`/`value`; [`google.cloud` 1.16.0](https://docs.ansible.com/projects/ansible/latest/collections/google/cloud/gcp_sql_instance_module.html)
models `gcp_sql_instance.settings.database_flags` as a list of name/value
dictionaries. `database_version` must explicitly identify PostgreSQL; missing
or templated engine identity cannot safely select this candidate. Implemented
INFO review reports each flag's declaration or unknown for missing, null,
expression, dynamic, duplicate or unidentifiable flag structures, excluding
Ansible removal tasks. KICS 2.2.3 represents a single Terraform flag block
as an object and repeated blocks as an array; Ansible flags are a list.
Exact fixture tests cover those shapes, missing/null values, expressions,
dynamic blocks, duplicates, unknown flag names, unrelated engines, and task
and resource attribution. No omitted flag is assumed to have an effective
value; unknown engine identity is unselected.
Do not equate either flag with successful extension creation, startup
activation, actual statement records, or delivery. Target V-206523,
V-206527, V-206616 and V-206624 as separate partial mappings only.

## Implemented mappings and verification

| Control(s) | Terraform query | Ansible query | Verified surface |
|---|---|---|---|
| V-278969 | `stig_dbms_version_declaration_review` (`fdcb75d6-2f10-5d28-b4b3-1f3afb21f954`) | `stig_dbms_version_declaration_review` (`0f6a234c-d5f9-531e-9fe0-92b881bf3a08`) | AWS RDS instance/cluster, Azure PostgreSQL Flexible Server, Google Cloud SQL, OCI Autonomous Database |
| V-206519 | `stig_postgresql_role_session_limit_review` (`04374635-57ce-50e6-8de3-ffcd0dfe52c2`); `stig_mysql_user_session_limit_review` (`1cdf47ba-d899-4833-94c5-8c63da1bbbd2`) | `stig_postgresql_role_session_limit_review` (`1a1820aa-c5f6-5f38-b0ad-2da19e3e9600`); `stig_mysql_user_session_limit_review` (`cdf9ec7f-50a9-478d-b7a3-3ead3d8ffce0`) | PostgreSQL/MySQL provider roles and Ansible PostgreSQL and MySQL/MariaDB user/global variable modules |
| V-206520 | `stig_database_authentication_integration_review` (`8b060588-e2da-57fb-bce1-89d330f848d6`) | `stig_database_authentication_integration_review` (`93d03b61-b14a-5c89-8099-27b3d5459223`) | AWS RDS instance/cluster IAM database-authentication option only; not all users or account management |
| V-206521 | `stig_database_grant_declaration_review` (`b07cd136-6b36-555c-881b-92f9626c5bbe`) | `stig_database_grant_declaration_review` (`b36d8e0b-d31b-591e-9b54-06266753a33e`) | PostgreSQL direct grants, memberships, role attributes and flags; MySQL privilege grants/role lists (Terraform); PostgreSQL privileges/memberships/user role flags and MySQL user/role grants (Ansible) |
| V-206523, V-206527, V-206616, V-206624 | `stig_cloudsql_postgresql_audit_review` (`cb27a23b-c1d9-4288-9952-e8849fd91936`) | `stig_postgresql_audit_class_review` (`a972c46b-50a9-4bb7-a8e0-b4bad33cd88b`) | PostgreSQL `pgaudit.log` task and Cloud SQL PostgreSQL flag declarations only; not event coverage or startup activation |
| V-206547 | `stig_postgresql_owner_declaration_review` (`52d542b3-2a60-5607-821a-00159a0d2396`) | `stig_postgresql_owner_declaration_review` (`6ddb3978-4c76-5d41-8a5c-2d63a87db81f`) | PostgreSQL database/schema owner fields and Ansible owner reassignment tasks |
| V-206548 | `stig_database_ddl_privilege_review` (`52932f76-4828-55b7-9d40-0dfa96811825`) | `stig_database_ddl_privilege_review` (`92991306-9113-5d0f-97e4-dc729797f0e4`) | PostgreSQL 19 / MySQL 8.4 token candidates in direct grant declarations; PostgreSQL Terraform schema policy `create/create_with_grant`; shared V-206521 queries additionally surface broader grant and membership declarations |
| V-206555 | Unverified | `stig_mysql_password_policy_review` (`5c52e979-7c0d-4511-a8a1-93f84f888f4f`) | MySQL global lifetime/history and account expiration task declarations only |
| V-206570, V-206604, V-206605 | `stig_dbms_at_rest_encryption_review` (`1b0157e9-a7cb-58bd-a751-33309801f89f`) | `stig_dbms_at_rest_encryption_review` (`1634ca5b-488a-5bb0-9eac-681eef650c2f`) | AWS RDS `storage_encrypted`; Azure SQL TDE; Google Cloud SQL CMEK on Terraform and Ansible. Azure Ansible SQL database module has no documented TDE input. |
| V-206642 | `stig_rds_audit_export_review` (`d9e848b3-a5cc-5b9f-b927-da162192ceee`) | `stig_rds_audit_export_review` (`61a104a8-33f9-540d-ba73-8f64bda884e1`) | AWS RDS instance/cluster log-export declarations |

`python3 tests/test_database_stig.py` runs each custom query in isolation
against the pinned KICS image, checks JSON report failure counters, and asserts
query IDs, exact findings/messages, search keys, and file/line attribution.
The fixtures include explicit, missing, null, expression, dynamic (Terraform),
multiple-resource, unrelated-resource, module alias/FQCN, and Ansible absent
task cases as applicable. `python3 tests/test_database_stig_inventory.py
--official-archive <zip>` verifies the full source inventory against the
official archive and checks the query mapping rows.

For Ansible, KICS 2.2.3 attributes results to task/module locations rather than
nested property lines. It emits `Failed to detect line` warnings for some
missing or templated properties, although the JSON result retains the
task/module line; tests assert the report line values. This parser limitation
does not permit property-level location claims.

Latest validation:

| Command | Result |
|---|---|
| `python tests\test_database_stig.py` | Passed isolated Terraform/Ansible Database SRG fixtures, including per-account password expiration, PostgreSQL and Cloud SQL audit declarations; exact findings and report failure counters verified. |
| `python tests\test_database_stig_inventory.py` | Passed; 142 distinct controls and mapping assertions verified. |
| `python tests\test_custom_query_tree.py` | Passed full custom-query-tree scans: Terraform 366 files / 59 queries / 798 informational findings; Ansible 244 files / 59 queries / 1054 informational findings. Zero parse or query-execution failures. Findings are informational and do not fail this evaluation gate. |
| Checkov 3.4.20 `--framework terraform` on Cloud SQL Terraform fixtures with `--skip-download` | Exited 1 with findings and a check-execution error: `CKV_GCP_110` raised `KeyError: 'value'` on the deliberate missing-value fixture. This is not a successful scanner run. |
| Checkov 3.4.20 `--framework ansible` on PostgreSQL audit fixtures with `--skip-download` | Exited 0 but printed no check or resource summary; coverage of the fixtures is not established. |
| Pylance file syntax checks for the three modified Python tests | Passed. |
| `ansible-lint` | Unavailable in the current environment; not run. |
| `git diff --check` | Passed; Git reported only existing LF-to-CRLF normalization warnings. |

These results validate the current implementation and parser coverage, not
guide-wide representation completeness. Fifteen controls have partial INFO
mappings; 100 additional partially checkable controls and 27 controls classified
manual/runtime have no query IDs in the mapping register. These are control counts, not a measure of static
representation completeness. Most controls and other engine,
provider, collection, and self-hosted representations remain unverified,
manual/runtime, or unmapped; consult the per-control mapping register before
interpreting any coverage claim.

Resume with PostgreSQL audit configuration in AWS RDS parameter groups:
[AWS RDS pgAudit setup](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Appendix.PostgreSQL.CommonDBATasks.pgaudit.basic-setup.html)
documents `shared_preload_libraries` and `pgaudit.log` (default `none`);
[`hashicorp/aws` 6.75.0 parameter groups](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/db_parameter_group.html.markdown)
have `family` and optional `parameter` blocks with required `name`/`value`.
This is a candidate, not an implemented mapping: verify PostgreSQL family
identification, cluster and Ansible module schemas, exact KICS parser shapes,
dynamic and unknown handling, and whether group attachment is observable
without guessing. Parameter group declarations alone cannot establish
attachment, extension creation, restart, or effective logging. The
[`amazon.aws` 12.1.0 documentation](https://docs.ansible.com/projects/ansible/latest/collections/amazon/aws/rds_param_group_module.html)
states that `rds_param_group` was removed in 10.0.0 and renamed to
`rds_instance_param_group`; verify the replacement's versioned schema rather
than assuming the old module still exists. Then assess
the other unmapped audit controls and all partially mapped controls across
engines and IaC representations, including static portions of the 27 controls
currently classified manual/runtime. Run `python tests\test_database_stig.py`,
`python tests\test_database_stig_inventory.py`, and
`python tests\test_custom_query_tree.py` after each batch, and rerun available
scanners independently. Investigate the Checkov fixture error separately;
do not mask it or mistake findings for execution failure. No evidence in the
present inventory establishes that all static candidates have been discovered.
