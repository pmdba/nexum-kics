# nexum-kics

Planning documents: [control inventory](docs/control-inventory.md),
[machine-readable control inventory](docs/control-inventory.csv),
[source manifest](docs/source-manifest.json), and
[implementation plan](docs/implementation-plan.md). The Network Infrastructure
Policy STIG source assessment and per-control mapping register are
[here](docs/network-infrastructure-policy-coverage.md) and
[here](docs/network-policy-mapping.csv). The Cloud SRG query
mappings, versions, tests and limitations are documented in
[Cloud query coverage](docs/cloud-query-coverage.md).
The Network Device Management SRG source reconciliation and query coverage
are documented in
[NDM coverage](docs/network-device-management-coverage.md).
The Red Hat Enterprise Linux 9 STIG V2R10 official-source reconciliation and
per-control implementation assessment are documented in
[RHEL 9 coverage](docs/rhel-9-stig-coverage.md), with the
[complete source inventory](docs/rhel-9-stig-inventory.csv) and
[control-to-representation ledger](docs/rhel-9-stig-mapping.csv).
The official Kubernetes STIG V2R6 source inventory and per-control
Terraform/Ansible coverage assessment are documented in
[Kubernetes coverage](docs/kubernetes-stig-coverage.md), with the
[complete inventory](docs/kubernetes-stig-inventory.csv) and
[representation matrix](docs/kubernetes-stig-mapping.csv).
The Database Security Requirements Guide V4R6 official-source reconciliation
and per-control provider/module assessment are documented in
[Database SRG coverage](docs/database-stig-coverage.md), with the
[complete inventory](docs/database-stig-inventory.csv) and
[control mapping](docs/database-stig-mapping.csv).

Validate the Network Infrastructure Policy inventory with
`python3 tests/test_network_policy_inventory.py`.
Validate the RHEL 9 V2R10 source inventory and mapping ledger with
`python3 tests/test_rhel9_inventory.py`; optionally pass
`--official-archive <zip>` to verify all source text against the downloaded
official archive. Run the RHEL 9 guarded service/Bluetooth fixtures with
`python3 tests/test_rhel9_service_declaration_review.py` and the package
declaration fixtures with
`python3 tests/test_rhel9_package_declaration_review.py`.
Pass `--official-archive <zip>` to reconcile it against a downloaded official archive.
Validate the Kubernetes STIG V2R6 inventory and mapping with
`python3 tests/test_kubernetes_stig_inventory.py`; optionally pass
`--official-archive <zip>` to reconcile all 92 rules against the official XCCDF.
Run its isolated Terraform and Ansible KICS fixtures with
`python3 tests/test_kubernetes_stig.py`.
Validate the Database SRG V4R6 inventory and mapping with
`python3 tests/test_database_stig_inventory.py`; optionally pass
`--official-archive <zip>` to reconcile all 142 controls against the official
archive. Run the isolated Terraform and Ansible Database query fixtures with
`python3 tests/test_database_stig.py`.
Run complete Terraform and Ansible custom-query-tree scans with
`python3 tests/test_custom_query_tree.py`; pass `--output-dir reports` to retain
JSON reports for publication.

Run the Network Infrastructure Policy STIG V-251368 fixtures with
`python3 tests/test_nip_deny_default_review.py`, and the V-251338 fixtures with
`python3 tests/test_nip_intrusion_inspection.py`. The OCI inspection fixtures
also exercise an informational observation mapped separately to V-251367;
they do not establish DPI capability or perimeter protection.
Run the Google Cloud V-251367 profile fixtures with
`python3 tests/test_nip_dpi_profile.py`.
Run the V-251360 NAT declaration fixtures with
`python3 tests/test_nip_nat_gateway.py`. These are review signals, not proof
of SIPRNet applicability or an unauthorized deployment.

Run their isolated KICS fixture tests with `python3 tests/test_firewall_logging.py`,
`python3 tests/test_gcp_cloud_ids_alert_scope.py`,
`python3 tests/test_gcp_firewall_protocol.py`,
`python3 tests/test_azure_idps.py`,
`python3 tests/test_azure_idps_exceptions.py`,
`python3 tests/test_azure_nsg_protocol.py`,
`python3 tests/test_azure_flow_log.py`,
`python3 tests/test_oci_nsg_protocol.py`,
`python3 tests/test_aws_network_firewall_logging.py`,
`python3 tests/test_aws_stateless_defaults.py`,
`python3 tests/test_aws_stateless_rules.py`,
`python3 tests/test_aws_tls_revocation.py`,
`python3 tests/test_aws_alb_client_certificate_expiry.py`,
`python3 tests/test_aws_alb_client_authentication.py`,
`python3 tests/test_aws_alb_revocation_source.py`,
`python3 tests/test_aws_inspector_ec2_scan_scope.py`,
`python3 tests/test_aws_internet_gateway_routes.py`,
`python3 tests/test_crosscloud_default_routes.py`,
`python3 tests/test_aws_all_protocol_ingress.py`,
`python3 tests/test_aws_boundary_protocols.py`,
and `python3 tests/test_oci_flow_logs.py`.
Run the Network Device Management V-202020 banner-review fixtures with
`python3 tests/test_ndm_pre_access_banner.py`. The findings are informational
and do not establish approved banner content, effective device behavior, or
control compliance.
Run the V-202017 user-authorization review fixtures with
`python3 tests/test_ndm_user_authorization.py`. Local privilege declarations
are informational and do not establish approved roles or effective
authorization.
Run the NDM NTP declaration fixtures for V-202112, V-264307 and V-264308 with
`python3 tests/test_ndm_ntp_configuration.py`; authentication/source
declarations do not establish approved cryptography, authoritative time
sources or actual clock synchronization. Run the V-202127/V-213467 remote-log
destination fixtures with
`python3 tests/test_ndm_remote_log_destinations.py`; literal destination
counts do not establish audit forwarding, centrality, boundary-device
applicability or operational delivery.
Run the V-202111 SNMP authentication declaration-review fixtures with
`python3 tests/test_ndm_snmp_hmac.py`; these INFO findings do not establish
FIPS validation, cryptographic-module mode, device applicability or effective
SNMP access. Junos authentication key values are withheld from findings, and
the VyOS mapping is limited to trap-target users.
Run the V-202132 AAA authentication declaration-review fixtures with
`python3 tests/test_ndm_aaa_authentication.py`; the IOS XE login server-group
reference and NX-OS server-host declarations are INFO-only and do not establish
primary authentication use, group membership, effective access, or boundary
device applicability. Shared-secret values are withheld.
Run the V-202019 invalid-logon attempt threshold fixture with
`python3 tests/test_ndm_invalid_logon_lockout.py`; the INFO query reports only
the declared IOS XE attempt count. The required 15-minute lockout duration
and effective behavior remain unverified.
