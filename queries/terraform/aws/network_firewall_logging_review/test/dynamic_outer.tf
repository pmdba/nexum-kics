variable "configs" {
  type = list(string)
}

resource "aws_networkfirewall_logging_configuration" "dynamic_outer" {
  firewall_arn = "arn:aws:network-firewall:us-east-1:123456789012:firewall/example"
  dynamic "logging_configuration" {
    for_each = var.configs
    content {
      log_destination_config {
        log_destination      = { bucketName = "example" }
        log_destination_type = "S3"
        log_type             = logging_configuration.value
      }
    }
  }
}
