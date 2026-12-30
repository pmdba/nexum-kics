resource "aws_vpc_security_group_ingress_rule" "inbound" {
  security_group_id = "sg-12345678"
  cidr_ipv4 = "10.0.0.0/8"
  ip_protocol = "-1"
}
