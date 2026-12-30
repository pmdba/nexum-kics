resource "aws_networkfirewall_tls_inspection_configuration" "unsupported_plural" {
  name = "unsupported-plural"
  tls_inspection_configuration {
    server_certificate_configurations {
      certificate_authority_arn = "arn:aws:acm:us-east-1:123456789012:certificate/example"
    }
  }
}
