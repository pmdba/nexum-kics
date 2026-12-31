resource "aws_security_group_rule" "unknown_direction" {
  security_group_id = "sg-example"
  type              = var.rule_direction
  protocol          = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_blocks       = ["10.0.0.0/8"]
}

resource "aws_vpc_security_group_egress_rule" "missing_properties" {
  security_group_id = "sg-example"
}
