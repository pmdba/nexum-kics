resource "google_cloud_ids_endpoint" "all_severities" {
  name     = "example"
  location = "us-central1-f"
  network  = "example-network"
  severity = "INFORMATIONAL"
  threat_exceptions = []
}
