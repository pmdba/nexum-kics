variable "protocol" {}
resource "oci_core_network_security_group_security_rule" "unknown" {
  direction = var.direction
  protocol  = var.protocol
}
resource "oci_core_network_security_group_security_rule" "missing" {
}
resource "oci_core_network_security_group_security_rule" "null" {
  direction = null
  protocol  = null
}
resource "oci_core_network_security_group_security_rule" "invalid" {
  direction = "INGRESS"
  protocol  = "999"
}
