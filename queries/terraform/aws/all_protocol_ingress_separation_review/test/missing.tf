resource "aws_vpc_security_group_ingress_rule" "missing" {
  cidr_ipv4 = "10.0.0.0/8"
}
