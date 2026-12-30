resource "aws_networkfirewall_logging_configuration" "flow" {
  firewall_arn = "arn:aws:network-firewall:us-east-1:123456789012:firewall/flow"
  logging_configuration {
    log_destination_config {
      log_destination      = { bucketName = "example" }
      log_destination_type = "S3"
      log_type             = "FLOW"
    }
  }
}

resource "aws_networkfirewall_logging_configuration" "alert" {
  firewall_arn = "arn:aws:network-firewall:us-east-1:123456789012:firewall/alert"
  logging_configuration {
    log_destination_config {
      log_destination      = { logGroup = "example" }
      log_destination_type = "CloudWatchLogs"
      log_type             = "ALERT"
    }
  }
}
