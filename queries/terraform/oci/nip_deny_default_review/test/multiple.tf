resource "oci_core_network_security_group_security_rule" "first" {
  network_security_group_id = "ocid1.networksecuritygroup.example"
  security_rules = [{
    direction = "INGRESS"
    protocol  = "6"
  }]
}

resource "oci_core_network_security_group_security_rule" "second" {
  network_security_group_id = "ocid1.networksecuritygroup.example"
  security_rules = [{
    direction = "EGRESS"
    protocol  = "17"
  }]
}
