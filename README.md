# nexum-kics

Planning documents: [control inventory](docs/control-inventory.md),
[machine-readable control inventory](docs/control-inventory.csv),
[source manifest](docs/source-manifest.json), and
[implementation plan](docs/implementation-plan.md). The cloud logging and
Azure IDPS mode review queries and their limitations are documented in
[Cloud query coverage](docs/cloud-query-coverage.md).

Run their isolated KICS fixture tests with `python3 tests/test_firewall_logging.py`,
`python3 tests/test_azure_idps.py`,
`python3 tests/test_azure_idps_exceptions.py`,
`python3 tests/test_aws_network_firewall_logging.py`,
`python3 tests/test_aws_stateless_defaults.py`,
`python3 tests/test_aws_stateless_rules.py`,
`python3 tests/test_aws_tls_revocation.py`,
`python3 tests/test_aws_alb_client_certificate_expiry.py`, and
`python3 tests/test_oci_flow_logs.py`.
