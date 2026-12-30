resource "oci_core_security_list" "unknown_protocol" {
  compartment_id = "ocid1.compartment.example"
  vcn_id         = "ocid1.vcn.example"
  ingress_security_rules {
    protocol = var.protocol
    source   = "10.0.0.0/8"
  }
}

resource "oci_core_security_list" "null_protocol" {
  compartment_id = "ocid1.compartment.example"
  vcn_id         = "ocid1.vcn.example"
  egress_security_rules {
    protocol    = null
    destination = "0.0.0.0/0"
  }
}
