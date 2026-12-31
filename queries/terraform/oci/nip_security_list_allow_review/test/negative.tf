resource "aws_security_group" "unrelated" {
  name = "not-an-oci-security-list"
}

resource "oci_core_security_list" "no_rules" {
  compartment_id = "ocid1.compartment.example"
  vcn_id         = "ocid1.vcn.example"
}
