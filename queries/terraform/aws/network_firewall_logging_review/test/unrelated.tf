resource "aws_networkfirewall_firewall" "unrelated" {
  name                = "example"
  firewall_policy_arn = "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/example"
  vpc_id              = "vpc-12345678"
}
