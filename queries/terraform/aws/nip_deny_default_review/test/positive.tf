resource "aws_vpc_security_group_ingress_rule" "web" {
  security_group_id = "sg-example"
  cidr_ipv4         = "10.0.0.0/8"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_security_group_rule" "database" {
  security_group_id = "sg-example"
  type              = "egress"
  protocol          = "tcp"
  from_port         = 5432
  to_port           = 5432
  cidr_blocks       = ["10.1.0.0/16"]
}
