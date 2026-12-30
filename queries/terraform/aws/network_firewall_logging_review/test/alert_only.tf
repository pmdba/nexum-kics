resource "aws_networkfirewall_logging_configuration" "alert_only" {
  firewall_arn = "arn:aws:network-firewall:us-east-1:123456789012:firewall/example"
  logging_configuration {
    log_destination_config {
      log_destination      = { logGroup = "example" }
      log_destination_type = "CloudWatchLogs"
      log_type             = "ALERT"
    }
  }
}
