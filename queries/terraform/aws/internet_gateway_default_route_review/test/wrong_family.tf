resource "aws_route" "wrong_family" {
  destination_cidr_block = "::/0"
  gateway_id = "igw-12345678"
}
