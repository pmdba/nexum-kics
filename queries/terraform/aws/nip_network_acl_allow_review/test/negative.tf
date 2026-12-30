resource "aws_network_acl_rule" "deny" {
  network_acl_id = "acl-example"
  rule_number    = 100
  protocol       = "tcp"
  rule_action    = "deny"
  cidr_block     = "10.0.0.0/8"
}

resource "aws_security_group" "unrelated" {
  name = "not-a-network-acl-rule"
}
