resource "aws_network_acl_rule" "dynamic_action" {
  for_each       = var.rules
  network_acl_id = "acl-example"
  rule_number    = each.value.rule_number
  protocol       = each.value.protocol
  rule_action    = each.value.action
}
