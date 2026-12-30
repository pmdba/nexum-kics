resource "google_compute_network" "unrelated" {
  name = "unrelated"
}

resource "google_compute_firewall" "disabled" {
  name     = "disabled"
  network  = "example"
  disabled = true
  source_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
  }
}
