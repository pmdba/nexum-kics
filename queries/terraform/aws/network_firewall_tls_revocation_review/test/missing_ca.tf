resource "aws_networkfirewall_tls_inspection_configuration" "missing_ca" {
  name = "missing-ca"
  tls_inspection_configuration {
    server_certificate_configuration {
      check_certificate_revocation_status {
        revoked_status_action = "DROP"
        unknown_status_action = "REJECT"
      }
      server_certificate {
        resource_arn = "arn:aws:acm:us-east-1:123456789012:certificate/example"
      }
      scope {
        protocols = [6]
        destination { address_definition = "0.0.0.0/0" }
      }
    }
  }
}
