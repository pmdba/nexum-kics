resource "azurerm_network_security_rule" "first" {
  access    = "Allow"
  direction = "Inbound"
}

resource "azurerm_network_security_rule" "second" {
  access    = "Allow"
  direction = "Outbound"
}
