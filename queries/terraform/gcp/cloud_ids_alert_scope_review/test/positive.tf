resource "google_cloud_ids_endpoint" "higher_threshold" {
  name     = "example"
  location = "us-central1-f"
  network  = "example-network"
  severity = "HIGH"
  threat_exceptions = []
}
