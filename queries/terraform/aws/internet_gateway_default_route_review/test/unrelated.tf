resource "aws_route" "vpn" {
  destination_cidr_block = "0.0.0.0/0"
  gateway_id = "vgw-12345678"
}

resource "aws_route" "variable_target" {
  destination_cidr_block = "0.0.0.0/0"
  gateway_id = var.gateway_id
}

resource "aws_route" "unresolved_module" {
  destination_cidr_block = "0.0.0.0/0"
  gateway_id = module.network.gateway_id
}

resource "aws_route" "nat" {
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id = "nat-12345678"
}

resource "aws_security_group" "unrelated" {
  destination_cidr_block = "0.0.0.0/0"
  gateway_id = "igw-12345678"
}
