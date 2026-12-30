variable "certificate_authority_arn" {
  type = string
}

resource "aws_networkfirewall_tls_inspection_configuration" "unknown_ca" {
  name = "unknown-ca"
  tls_inspection_configuration {
    server_certificate_configuration {
      certificate_authority_arn = var.certificate_authority_arn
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
