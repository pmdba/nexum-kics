resource "google_compute_firewall" "unlogged" {
  name           = "unlogged"
  network        = "example"
  direction      = "INGRESS"
  enable_logging = false
  source_ranges  = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
  }
}
