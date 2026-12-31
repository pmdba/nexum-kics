resource "aws_nat_gateway" "aws" {
  subnet_id = "subnet"
}

resource "azurerm_nat_gateway" "azure" {
  name = "nat"
  resource_group_name = "group"
  location = "region"
}

resource "google_compute_router_nat" "google" {
  name = "nat"
  router = "router"
}

resource "oci_core_nat_gateway" "oci" {
  compartment_id = "compartment"
  vcn_id = "vcn"
}
