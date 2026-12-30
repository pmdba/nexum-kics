variable "protocol" {
  type = string
}

resource "aws_vpc_security_group_ingress_rule" "unknown" {
  ip_protocol = var.protocol
}
