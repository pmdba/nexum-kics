resource "aws_vpc_security_group_egress_rule" "invalid_ports" {
  ip_protocol = "-1"
  from_port = 22
}
