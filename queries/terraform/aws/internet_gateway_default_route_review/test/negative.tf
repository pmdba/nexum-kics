resource "aws_route" "other_destination" {
  destination_cidr_block = "10.0.0.0/8"
  gateway_id = "igw-12345678"
}
