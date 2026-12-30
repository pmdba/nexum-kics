resource "google_compute_firewall" "logged" {
  name      = "logged"
  network   = "example"
  direction = "EGRESS"
  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
  allow {
    protocol = "tcp"
  }
}
