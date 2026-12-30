resource "google_compute_route" "specific" {
  dest_range       = "10.0.0.0/8"
  next_hop_gateway = "default-internet-gateway"
}
resource "google_compute_route" "other_hop" {
  dest_range   = "0.0.0.0/0"
  next_hop_ip  = "10.0.0.1"
}
resource "unrelated" "example" {
  dest_range = "0.0.0.0/0"
}
