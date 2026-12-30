resource "aws_route" "ipv6" {
  route_table_id = "rtb-12345678"
  destination_ipv6_cidr_block = "::/0"
  gateway_id = "igw-12345678901234567"
}
