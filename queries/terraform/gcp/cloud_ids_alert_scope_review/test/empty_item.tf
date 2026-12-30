resource "google_cloud_ids_endpoint" "empty_item" {
  severity = "INFORMATIONAL"
  threat_exceptions = [""]
}
