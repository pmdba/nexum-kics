resource "oci_core_security_list" "ingress" {
  compartment_id = "ocid1.compartment.example"
  vcn_id         = "ocid1.vcn.example"
  ingress_security_rules {
    protocol = "6"
    source   = "10.0.0.0/8"
  }
}

resource "oci_core_security_list" "egress" {
  compartment_id = "ocid1.compartment.example"
  vcn_id         = "ocid1.vcn.example"
  egress_security_rules {
    protocol    = "all"
    destination = "0.0.0.0/0"
  }
}
