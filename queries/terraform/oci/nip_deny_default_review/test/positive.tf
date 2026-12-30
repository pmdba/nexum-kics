resource "oci_core_network_security_group_security_rule" "ingress" {
  network_security_group_id = "ocid1.networksecuritygroup.example"
  direction                 = "INGRESS"
  protocol                  = "6"
  security_rules = [{
    direction = "INGRESS"
    protocol  = "6"
    source    = "10.0.0.0/8"
  }]
}

resource "oci_core_network_security_group_security_rule" "egress" {
  network_security_group_id = "ocid1.networksecuritygroup.example"
  security_rules = [{
    direction = "EGRESS"
    protocol  = "all"
    destination = "0.0.0.0/0"
  }]
}
