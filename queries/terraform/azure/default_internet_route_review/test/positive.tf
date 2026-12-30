resource "azurerm_route" "ipv4" {
  address_prefix = "0.0.0.0/0"
  next_hop_type  = "Internet"
}
resource "azurerm_route" "ipv6" {
  address_prefix = "::/0"
  next_hop_type  = "Internet"
}
