variable "prefix" {}
variable "target" {}
resource "oci_core_route_table" "unknown_prefix" {
  route_rules {
    destination       = var.prefix
    destination_type  = "CIDR_BLOCK"
    network_entity_id = oci_core_internet_gateway.public.id
  }
}
resource "oci_core_route_table" "unknown_target" {
  route_rules {
    destination       = "0.0.0.0/0"
    destination_type  = "CIDR_BLOCK"
    network_entity_id = var.target
  }
}
resource "oci_core_route_table" "missing" {
  route_rules {
    network_entity_id = oci_core_internet_gateway.public.id
  }
}
resource "oci_core_route_table" "conflicting_destination" {
  route_rules {
    destination       = "0.0.0.0/0"
    cidr_block        = "10.0.0.0/8"
    network_entity_id = oci_core_internet_gateway.public.id
  }
}
