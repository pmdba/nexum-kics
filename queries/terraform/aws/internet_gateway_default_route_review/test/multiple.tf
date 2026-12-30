resource "aws_route" "first" {
  destination_cidr_block = "0.0.0.0/0"
  gateway_id = "igw-12345678"
}

resource "aws_route" "second" {
  destination_ipv6_cidr_block = "::/0"
  gateway_id = "igw-12345678"
}
