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

Validate the Network Infrastructure Policy inventory with
`python3 tests/test_network_policy_inventory.py`.
Pass `--official-archive <zip>` to reconcile it against a downloaded official archive.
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
