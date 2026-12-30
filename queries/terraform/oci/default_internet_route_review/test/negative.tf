resource "oci_core_route_table" "specific" {
  route_rules {
    destination       = "10.0.0.0/8"
    destination_type  = "CIDR_BLOCK"
    network_entity_id = "ocid1.internetgateway.oc1..example"
  }
}
resource "oci_core_route_table" "other_target" {
  route_rules {
    destination       = "0.0.0.0/0"
    destination_type  = "CIDR_BLOCK"
    network_entity_id = "ocid1.natgateway.oc1..example"
  }
}
resource "unrelated" "example" {
  network_entity_id = "ocid1.internetgateway.oc1..example"
}
