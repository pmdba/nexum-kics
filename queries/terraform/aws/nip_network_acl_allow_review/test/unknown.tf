resource "aws_network_acl_rule" "missing" {
  network_acl_id = "acl-example"
  rule_number    = 100
  protocol       = "tcp"
}

resource "aws_network_acl_rule" "null" {
  network_acl_id = "acl-example"
  rule_number    = 110
  protocol       = "tcp"
  rule_action    = null
}

resource "aws_network_acl_rule" "unknown" {
  network_acl_id = "acl-example"
  rule_number    = 120
  protocol       = var.protocol
  rule_action    = var.action
}
