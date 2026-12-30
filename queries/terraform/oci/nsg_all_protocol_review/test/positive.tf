resource "oci_core_network_security_group_security_rule" "inbound" {
  direction = "INGRESS"
  protocol  = "all"
}
resource "oci_core_network_security_group_security_rule" "outbound" {
  direction = "EGRESS"
  protocol  = "all"
}
