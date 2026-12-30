variable "gateway" {}
variable "prefix" {}
resource "google_compute_route" "unknown_gateway" {
  dest_range       = "0.0.0.0/0"
  next_hop_gateway = var.gateway
}
resource "google_compute_route" "unknown_destination" {
  dest_range       = var.prefix
  next_hop_gateway = "default-internet-gateway"
}
resource "google_compute_route" "invalid_destination" {
  dest_range       = "invalid"
  next_hop_gateway = "default-internet-gateway"
}
