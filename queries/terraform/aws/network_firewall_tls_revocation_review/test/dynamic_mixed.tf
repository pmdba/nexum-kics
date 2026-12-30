variable "checks" {
  type = list(string)
}

resource "aws_networkfirewall_tls_inspection_configuration" "dynamic_mixed" {
  name = "dynamic-mixed"
  tls_inspection_configuration {
    server_certificate_configuration {
      certificate_authority_arn = "arn:aws:acm:us-east-1:123456789012:certificate/example"
      check_certificate_revocation_status {
        revoked_status_action = "DROP"
        unknown_status_action = "REJECT"
      }
      dynamic "check_certificate_revocation_status" {
        for_each = var.checks
        content {
          revoked_status_action = check_certificate_revocation_status.value
          unknown_status_action = "PASS"
        }
      }
      scope {
        protocols = [6]
        destination { address_definition = "0.0.0.0/0" }
      }
    }
  }
}
