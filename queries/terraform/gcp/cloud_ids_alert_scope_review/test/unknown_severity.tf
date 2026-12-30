variable "severity" {
  type = string
}

resource "google_cloud_ids_endpoint" "unknown_severity" {
  severity = var.severity
  threat_exceptions = []
}
