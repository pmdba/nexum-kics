resource "aws_nat_gateway" "unknown" {
  subnet_id = var.subnet_id
  connectivity_type = null
  count = null
}

resource "oci_core_nat_gateway" "unknown" {
  compartment_id = var.compartment
  vcn_id = null
}
