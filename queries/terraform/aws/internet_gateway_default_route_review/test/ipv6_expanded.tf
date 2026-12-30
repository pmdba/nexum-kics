resource "aws_route" "ipv6_expanded" {
  destination_ipv6_cidr_block = "0:0:0:0:0:0:0:0/0"
  gateway_id = "igw-12345678"
}
