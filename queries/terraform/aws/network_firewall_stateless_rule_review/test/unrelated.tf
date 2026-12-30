resource "aws_networkfirewall_rule_group" "stateful" {
  capacity = 100
  name     = "stateful"
  type     = "STATEFUL"
  rules    = "pass tcp any any -> any any (sid:1;)"
}

resource "aws_networkfirewall_firewall" "unrelated" {
  name                = "example"
  firewall_policy_arn = "example"
  vpc_id              = "example"
}
