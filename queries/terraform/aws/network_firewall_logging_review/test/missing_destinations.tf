resource "aws_networkfirewall_logging_configuration" "missing_destinations" {
  firewall_arn = "arn:aws:network-firewall:us-east-1:123456789012:firewall/example"
  logging_configuration {}
}
