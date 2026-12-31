resource "google_network_security_security_profile" "mirror" {
  name = "mirror"
  type = "CUSTOM_MIRRORING"
}

resource "google_network_security_security_profile" "intercept" {
  name = "intercept"
  type = "CUSTOM_INTERCEPT"
}

resource "google_compute_network" "unrelated" {
  name = "unrelated"
}
