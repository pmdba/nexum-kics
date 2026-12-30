resource "google_cloud_ids_endpoint" "low" {
  severity = "LOW"
  threat_exceptions = []
}

resource "google_cloud_ids_endpoint" "medium" {
  severity = "MEDIUM"
  threat_exceptions = []
}

resource "google_cloud_ids_endpoint" "critical" {
  severity = "CRITICAL"
  threat_exceptions = []
}
