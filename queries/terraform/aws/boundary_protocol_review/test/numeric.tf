resource "aws_vpc_security_group_egress_rule" "numeric" {
  ip_protocol = -1
}
