variable "exceptions" {
  type = list(string)
}

resource "google_cloud_ids_endpoint" "unknown_list" {
  severity = "INFORMATIONAL"
  threat_exceptions = var.exceptions
}
