resource "google_compute_firewall" "unknown_allow" {
  name    = "unknown-allow"
  network = "review-network"
  allow   = var.firewall_rules
}

resource "google_compute_firewall" "missing_rules" {
  name    = "missing-rules"
  network = "review-network"
}

resource "google_compute_firewall" "unknown_disabled" {
  name     = "unknown-disabled"
  network  = "review-network"
  disabled = var.disabled
  allow {
    protocol = "tcp"
  }
}
