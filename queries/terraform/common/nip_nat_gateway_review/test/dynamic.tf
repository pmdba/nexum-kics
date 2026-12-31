resource "google_compute_router_nat" "dynamic" {
  for_each = var.gateways
  name = each.key
  router = each.value.router
}

resource "aws_nat_gateway" "counted" {
  count = var.gateway_count
  subnet_id = var.subnet_id
}
