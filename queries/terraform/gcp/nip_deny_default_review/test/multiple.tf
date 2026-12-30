resource "google_compute_firewall" "first" {
  name    = "first"
  network = "review-network"
  allow {
    protocol = "tcp"
  }
}

resource "google_compute_firewall" "second" {
  name    = "second"
  network = "review-network"
  allow {
    protocol = "udp"
  }
}
