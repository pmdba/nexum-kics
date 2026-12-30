resource "aws_networkfirewall_tls_inspection_configuration" "blocked" {
  name = "blocked"
  tls_inspection_configuration {
    server_certificate_configuration {
      certificate_authority_arn = "arn:aws:acm:us-east-1:123456789012:certificate/example"
      check_certificate_revocation_status {
        revoked_status_action = "DROP"
        unknown_status_action = "REJECT"
      }
      scope {
        protocols = [6]
        destination { address_definition = "0.0.0.0/0" }
      }
    }
  }
}
