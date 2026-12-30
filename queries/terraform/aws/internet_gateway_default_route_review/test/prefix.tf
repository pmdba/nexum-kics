resource "aws_route" "prefix" {
  destination_prefix_list_id = "pl-12345678"
  gateway_id = "igw-12345678"
}
