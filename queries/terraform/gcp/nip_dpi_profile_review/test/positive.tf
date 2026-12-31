resource "google_network_security_security_profile" "threat" {
  name = "threat"
  type = "THREAT_PREVENTION"
}

resource "google_network_security_security_profile" "url" {
  name = "url"
  type = "URL_FILTERING"
}

resource "google_network_security_security_profile" "wildfire" {
  name = "wildfire"
  type = "WILDFIRE_ANALYSIS"
}
