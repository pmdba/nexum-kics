resource "oci_core_network_security_group_security_rule" "tcp" {
  direction = "INGRESS"
  protocol  = "6"
}
resource "unrelated" "example" {
  protocol = "all"
}
