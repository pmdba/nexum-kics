resource "google_compute_firewall" "explicit_null" {
  name           = "explicit-null"
  network        = "example"
  enable_logging = null
  source_ranges  = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
  }
}
