resource "aws_vpc_security_group_ingress_rule" "invalid_ports" {
  ip_protocol = "-1"
  from_port = 22
  to_port = 443
}
