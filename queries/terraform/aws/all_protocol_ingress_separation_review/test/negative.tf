resource "aws_vpc_security_group_ingress_rule" "tcp" {
  security_group_id = "sg-12345678"
  cidr_ipv4 = "10.0.0.0/8"
  ip_protocol = "tcp"
  from_port = 443
  to_port = 443
}
