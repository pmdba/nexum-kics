variable "protocol" {
  type = string
}

resource "aws_vpc_security_group_egress_rule" "unknown" {
  ip_protocol = var.protocol
}
