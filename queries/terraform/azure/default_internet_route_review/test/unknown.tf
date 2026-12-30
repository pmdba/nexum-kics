variable "prefix" {}
resource "azurerm_route" "unknown" {
  address_prefix = var.prefix
  next_hop_type  = "Internet"
}
resource "azurerm_route" "missing" {
  next_hop_type = "Internet"
}
resource "azurerm_route" "invalid" {
  address_prefix = "not-a-prefix"
  next_hop_type  = "Internet"
}
