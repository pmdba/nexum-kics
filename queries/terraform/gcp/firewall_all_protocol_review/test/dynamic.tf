variable "protocols" {}
resource "google_compute_firewall" "dynamic" {
  dynamic "allow" {
    for_each = var.protocols
    content {
      protocol = allow.value
    }
  }
}
resource "google_compute_firewall" "mixed" {
  allow {
    protocol = "all"
  }
  dynamic "allow" {
    for_each = var.protocols
    content {
      protocol = allow.value
    }
  }
}
resource "google_compute_firewall" "repeated" {
  allow {
    protocol = "all"
  }
  allow {
    protocol = var.protocol
  }
}
