resource "aws_networkfirewall_tls_inspection_configuration" "missing_action" {
  name = "missing-action"
  tls_inspection_configuration {
    server_certificate_configuration {
      certificate_authority_arn = "arn:aws:acm:us-east-1:123456789012:certificate/example"
      check_certificate_revocation_status {
        unknown_status_action = "DROP"
      }
      scope {
        protocols = [6]
        destination { address_definition = "0.0.0.0/0" }
      }
    }
  }
}
