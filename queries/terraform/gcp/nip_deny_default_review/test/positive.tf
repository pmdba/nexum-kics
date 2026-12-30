resource "google_compute_firewall" "allow_ingress" {
  name    = "review-allow-ingress"
  network = "review-network"
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}

resource "google_compute_firewall" "allow_egress" {
  name      = "review-allow-egress"
  network   = "review-network"
  direction = "EGRESS"
  allow {
    protocol = "tcp"
  }
}
