resource "google_compute_firewall" "unknown_disabled" {
  name           = "unknown-disabled"
  network        = "example"
  disabled       = var.disabled
  enable_logging = false
  source_ranges  = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
  }

  variable "disabled" {
    type = bool
  }
}
