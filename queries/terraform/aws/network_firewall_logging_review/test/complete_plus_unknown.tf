variable "extra_log_type" {
  type = string
}

resource "aws_networkfirewall_logging_configuration" "complete_plus_unknown" {
  firewall_arn = "arn:aws:network-firewall:us-east-1:123456789012:firewall/example"
  logging_configuration {
    log_destination_config {
      log_destination      = { bucketName = "example" }
      log_destination_type = "S3"
      log_type             = "FLOW"
    }
    log_destination_config {
      log_destination      = { logGroup = "example" }
      log_destination_type = "CloudWatchLogs"
      log_type             = "ALERT"
    }
    log_destination_config {
      log_destination      = { bucketName = "example" }
      log_destination_type = "S3"
      log_type             = var.extra_log_type
    }
  }
}
