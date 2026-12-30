resource "aws_route" "conflict" {
  destination_cidr_block = "0.0.0.0/0"
  destination_ipv6_cidr_block = "::/0"
  gateway_id = "igw-12345678"
}
