resource "aws_networkfirewall_firewall" "unrelated" {
  name                = "example"
  firewall_policy_arn = "example"
  vpc_id              = "example"
}
