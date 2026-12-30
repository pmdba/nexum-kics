resource "aws_vpc_security_group_ingress_rule" "invalid" {
  ip_protocol = "invalid"
}
