resource "google_cloud_ids_endpoint" "invalid" {
  severity = "BOGUS"
  threat_exceptions = 7
}
