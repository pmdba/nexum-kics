resource "aws_network_acl" "dynamic" {
  vpc_id = "vpc-example"
  dynamic "ingress" {
    for_each = var.rules
    content {
      action = ingress.value.action
      protocol = ingress.value.protocol
      rule_no = ingress.value.rule_no
      from_port = ingress.value.from_port
      to_port = ingress.value.to_port
      cidr_block = ingress.value.cidr_block
    }
  }
  dynamic "egress" {
    for_each = var.rules
    content {
      action = egress.value.action
      protocol = egress.value.protocol
      rule_no = egress.value.rule_no
      from_port = egress.value.from_port
      to_port = egress.value.to_port
      cidr_block = egress.value.cidr_block
    }
  }
}
