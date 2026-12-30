resource "google_compute_firewall" "deny_only" {
  name    = "deny-only"
  network = "review-network"
  deny {
    protocol = "all"
  }
}

resource "google_compute_firewall" "disabled_allow" {
  name     = "disabled-allow"
  network  = "review-network"
  disabled = true
  allow {
    protocol = "tcp"
  }
}

resource "google_storage_bucket" "unrelated" {
  name     = "unrelated"
  location = "US"
}
