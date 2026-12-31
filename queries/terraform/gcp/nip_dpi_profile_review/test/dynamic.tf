resource "google_network_security_security_profile" "dynamic" {
  for_each = var.profiles
  name = each.key
  type = each.value.type
}
