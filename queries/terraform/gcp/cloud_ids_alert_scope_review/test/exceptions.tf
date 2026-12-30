resource "google_cloud_ids_endpoint" "excluded_threat" {
  severity = "INFORMATIONAL"
  threat_exceptions = ["12345"]
}
