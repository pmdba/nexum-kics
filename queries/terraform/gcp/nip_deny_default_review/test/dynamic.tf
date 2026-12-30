resource "google_compute_firewall" "dynamic_allow" {
  name    = "dynamic-allow"
  network = "review-network"
  dynamic "allow" {
    for_each = var.rules
    content {
      protocol = allow.value.protocol
    }
  }
}
