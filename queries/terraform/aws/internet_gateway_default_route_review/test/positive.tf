resource "aws_route" "ipv4" {
  route_table_id = "rtb-12345678"
  destination_cidr_block = "0.0.0.0/0"
  gateway_id = "igw-12345678"
}
