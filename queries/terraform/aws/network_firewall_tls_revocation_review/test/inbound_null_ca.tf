resource "aws_networkfirewall_tls_inspection_configuration" "inbound_null_ca" {
  name = "inbound-null-ca"
  tls_inspection_configuration {
    server_certificate_configuration {
      certificate_authority_arn = null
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
