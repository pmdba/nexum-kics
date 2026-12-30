variable "protocol" {}
resource "azurerm_network_security_rule" "unknown" {
  direction = var.direction
  access    = var.access
  protocol  = var.protocol
}
resource "azurerm_network_security_rule" "missing" {
}
resource "azurerm_network_security_rule" "null" {
  direction = null
  access    = null
  protocol  = null
}
