resource "oci_core_network_security_group_security_rule" "null_rules" {
  network_security_group_id = "ocid1.networksecuritygroup.example"
  security_rules            = null
}

resource "oci_core_network_security_group_security_rule" "unknown_item" {
  network_security_group_id = "ocid1.networksecuritygroup.example"
  security_rules = [{
    direction = var.direction
    protocol  = var.protocol
  }]
}
