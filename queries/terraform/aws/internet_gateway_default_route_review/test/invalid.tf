resource "aws_route" "invalid" {
  destination_cidr_block = "not-a-cidr"
  gateway_id = "igw-12345678"
}
