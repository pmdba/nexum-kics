resource "oci_core_network_security_group" "unrelated" {
  compartment_id = "ocid1.compartment.example"
  vcn_id         = "ocid1.vcn.example"
  display_name   = "not-a-rule-resource"
}
