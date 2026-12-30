resource "oci_core_security_list" "dynamic" {
  compartment_id = "ocid1.compartment.example"
  vcn_id         = "ocid1.vcn.example"
  dynamic "ingress_security_rules" {
    for_each = var.rules
    content {
      protocol = ingress_security_rules.value.protocol
      source   = ingress_security_rules.value.source
    }
  }
}
