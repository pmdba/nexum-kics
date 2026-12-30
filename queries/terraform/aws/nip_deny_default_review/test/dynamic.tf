resource "aws_security_group_rule" "dynamic_direction" {
  security_group_id = "sg-example"
  type              = "${var.direction}"
  protocol          = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_blocks       = ["10.0.0.0/8"]
}
