resource "aws_networkfirewall_tls_inspection_configuration" "no_identity" {
  name = "no-identity"
  tls_inspection_configuration {
    server_certificate_configuration {
      scope {
        protocols = [6]
        destination { address_definition = "0.0.0.0/0" }
      }
    }
  }
}
