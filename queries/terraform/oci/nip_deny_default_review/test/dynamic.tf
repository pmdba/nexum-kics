resource "oci_core_network_security_group_security_rule" "dynamic" {
  network_security_group_id = "ocid1.networksecuritygroup.example"
  dynamic "security_rules" {
    for_each = var.rules
    content {
      direction = security_rules.value.direction
      protocol  = security_rules.value.protocol
    }
  }
}
