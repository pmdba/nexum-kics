resource "google_network_security_security_profile" "missing" {
  name = "missing"
}

resource "google_network_security_security_profile" "null" {
  name = "null"
  type = null
}

resource "google_network_security_security_profile" "expression" {
  name = "expression"
  type = var.profile_type
}

resource "google_network_security_security_profile" "invalid" {
  name = "invalid"
  type = "FUTURE_TYPE"
}
