resource "aws_network_acl_rule" "deny" {
  network_acl_id = "acl-example"
  rule_number    = 100
  egress         = false
  protocol       = "-1"
  rule_action    = "deny"
  cidr_block     = "10.0.0.0/8"
}
