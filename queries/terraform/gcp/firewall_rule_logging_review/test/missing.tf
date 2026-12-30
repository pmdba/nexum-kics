resource "google_compute_firewall" "missing" {
  name    = "missing"
  network = "example"
  source_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
  }
}
