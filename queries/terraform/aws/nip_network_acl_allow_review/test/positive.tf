resource "aws_network_acl_rule" "ingress" {
  network_acl_id = "acl-example"
  rule_number    = 100
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "10.0.0.0/8"
}

resource "aws_network_acl_rule" "egress" {
  network_acl_id = "acl-example"
  rule_number    = 110
  protocol       = "-1"
  rule_action    = "allow"
  egress         = true
  cidr_block     = "0.0.0.0/0"
}
