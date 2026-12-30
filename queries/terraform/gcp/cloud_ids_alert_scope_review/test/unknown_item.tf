variable "exception" {
  type = string
}

resource "google_cloud_ids_endpoint" "unknown_item" {
  severity = "INFORMATIONAL"
  threat_exceptions = ["12345", var.exception]
}
