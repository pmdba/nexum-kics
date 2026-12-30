resource "google_compute_firewall" "inbound" {
  allow {
    protocol = "all"
  }
}

resource "google_compute_firewall" "outbound" {
  direction = "EGRESS"
  disabled  = false
  allow {
    protocol = "all"
  }
}
