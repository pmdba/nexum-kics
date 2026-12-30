variable "configurations" {
  type = list(string)
}

resource "aws_networkfirewall_tls_inspection_configuration" "dynamic_parent" {
  name = "dynamic-parent"
  dynamic "tls_inspection_configuration" {
    for_each = var.configurations
    content {
      server_certificate_configuration {
        certificate_authority_arn = tls_inspection_configuration.value
        scope {
          protocols = [6]
          destination { address_definition = "0.0.0.0/0" }
        }
      }
    }
  }
}
