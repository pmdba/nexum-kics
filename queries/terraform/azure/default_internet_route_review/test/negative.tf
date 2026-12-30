resource "azurerm_route" "specific" {
  address_prefix = "10.0.0.0/8"
  next_hop_type  = "Internet"
}
resource "azurerm_route" "private" {
  address_prefix = "0.0.0.0/0"
  next_hop_type  = "VirtualAppliance"
}
resource "unrelated" "example" {
  next_hop_type = "Internet"
}
