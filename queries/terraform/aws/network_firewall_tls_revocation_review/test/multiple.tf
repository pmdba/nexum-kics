resource "aws_networkfirewall_tls_inspection_configuration" "first" {
  name = "first"
  tls_inspection_configuration {
    server_certificate_configuration {
      certificate_authority_arn = "arn:aws:acm:us-east-1:123456789012:certificate/example"
      check_certificate_revocation_status {
        revoked_status_action = "PASS"
        unknown_status_action = "DROP"
      }
      scope {
        protocols = [6]
        destination { address_definition = "0.0.0.0/0" }
      }
    }
  }
}

resource "aws_networkfirewall_tls_inspection_configuration" "second" {
  name = "second"
  tls_inspection_configuration {
    server_certificate_configuration {
      certificate_authority_arn = "arn:aws:acm:us-east-1:123456789012:certificate/example"
      check_certificate_revocation_status {
        revoked_status_action = "DROP"
        unknown_status_action = "PASS"
      }
      scope {
        protocols = [6]
        destination { address_definition = "0.0.0.0/0" }
      }
    }
  }
}
