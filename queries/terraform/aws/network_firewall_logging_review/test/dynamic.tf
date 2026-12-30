variable "log_types" {
  type = list(string)
}

resource "aws_networkfirewall_logging_configuration" "dynamic" {
  firewall_arn = "arn:aws:network-firewall:us-east-1:123456789012:firewall/example"
  logging_configuration {
    dynamic "log_destination_config" {
      for_each = var.log_types
      content {
        log_destination      = { bucketName = "example" }
        log_destination_type = "S3"
        log_type             = log_destination_config.value
      }
    }
  }
}
