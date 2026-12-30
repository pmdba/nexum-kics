resource "aws_vpc_security_group_ingress_rule" "first" {
  ip_protocol = "-1"
}

resource "aws_vpc_security_group_ingress_rule" "second" {
  ip_protocol = "-1"
}
