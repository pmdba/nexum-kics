resource "aws_vpc_security_group_egress_rule" "egress" {
  ip_protocol = "-1"
}

resource "aws_security_group" "unrelated" {
  ip_protocol = "-1"
}
