resource "google_compute_firewall" "unrelated" {
  severity = "HIGH"
  threat_exceptions = ["12345"]
}
