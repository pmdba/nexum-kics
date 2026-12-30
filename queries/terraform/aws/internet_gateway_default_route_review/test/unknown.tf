variable "destination" {
  type = string
}

resource "aws_route" "unknown" {
  destination_cidr_block = var.destination
  gateway_id = "igw-12345678"
}
