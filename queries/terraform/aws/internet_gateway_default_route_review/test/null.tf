resource "aws_route" "null" {
  destination_cidr_block = null
  gateway_id = "igw-12345678"
}
