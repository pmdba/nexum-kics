resource "google_compute_firewall" "dynamic_logging" {
  name    = "dynamic-logging"
  network = "example"
  source_ranges = ["10.0.0.0/8"]
  dynamic "log_config" {
    for_each = var.log_configs
    content {
      metadata = log_config.value
    }

    variable "log_configs" {
      type = list(string)
    }
  }
  allow {
    protocol = "tcp"
  }
}
