# nexum-kics

Planning documents: [control inventory](docs/control-inventory.md),
[machine-readable control inventory](docs/control-inventory.csv),
[source manifest](docs/source-manifest.json), and
[implementation plan](docs/implementation-plan.md). The Cloud SRG query
mappings, versions, tests and limitations are documented in
[Cloud query coverage](docs/cloud-query-coverage.md).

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
