variable "log_type" {
  type = string
}

resource "aws_networkfirewall_logging_configuration" "unknown" {
  firewall_arn = "arn:aws:network-firewall:us-east-1:123456789012:firewall/example"
  logging_configuration {
    log_destination_config {
      log_destination      = { bucketName = "example" }
      log_destination_type = "S3"
      log_type             = var.log_type
    }
  }
}
