variable "protocol" {}
variable "direction" {}
variable "disabled" {}
resource "google_compute_firewall" "unknown" {
  direction = var.direction
  disabled  = var.disabled
  allow {
    protocol = var.protocol
  }
}
resource "google_compute_firewall" "missing" {
  allow {}
}
resource "google_compute_firewall" "null" {
  direction = null
  disabled  = null
  allow {
    protocol = null
  }
}
resource "google_compute_firewall" "invalid" {
  allow {
    protocol = "999"
  }
}
resource "google_compute_firewall" "unknown_allow" {
  allow = var.rules
}
resource "google_compute_firewall" "null_allow" {
  allow = null
}
