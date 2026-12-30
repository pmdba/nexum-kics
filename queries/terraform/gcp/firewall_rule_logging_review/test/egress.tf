resource "google_compute_firewall" "unlogged_egress" {
  name           = "unlogged-egress"
  network        = "example"
  direction      = "EGRESS"
  enable_logging = false
  allow {
    protocol = "tcp"
  }
}
