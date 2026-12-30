resource "google_compute_firewall" "unknown" {
  name           = "unknown"
  network        = "example"
  enable_logging = var.enable_logging
  source_ranges  = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
  }

  variable "enable_logging" {
    type = bool
  }
}
