resource "google_compute_firewall" "deny" {
  deny {
    protocol = "all"
  }
}

resource "google_compute_firewall" "dynamic_deny" {
  dynamic "deny" {
    for_each = var.protocols
    content {
      protocol = deny.value
    }
  }
}

resource "google_compute_firewall" "specific" {
  allow {
    protocol = "tcp"
  }
  allow {
    protocol = "17"
  }
}

resource "google_compute_firewall" "disabled" {
  disabled = true
  allow {
    protocol = "all"
  }
}

resource "unrelated" "example" {
  allow {
    protocol = "all"
  }
}
