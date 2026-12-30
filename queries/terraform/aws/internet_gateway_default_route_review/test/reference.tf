resource "aws_route" "reference" {
  route_table_id = "rtb-12345678"
  destination_cidr_block = "0.0.0.0/0"
  gateway_id = aws_internet_gateway.example.id
}
