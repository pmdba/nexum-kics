resource "google_compute_firewall" "legacy_enabled" {
  name           = "legacy-enabled"
  network        = "example"
  enable_logging = true
  source_ranges  = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
  }
}
