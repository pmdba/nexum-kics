resource "aws_vpc_security_group_ingress_rule" "tcp" {
  ip_protocol = "tcp"
  from_port = 443
  to_port = 443
}

resource "aws_vpc_security_group_egress_rule" "udp" {
  ip_protocol = "17"
}
