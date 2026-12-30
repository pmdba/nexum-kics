resource "azurerm_network_security_rule" "wide" {
  direction = "Inbound"
  access    = "Allow"
  protocol  = "*"
}
resource "azurerm_network_security_rule" "egress" {
  direction = "Outbound"
  access    = "Allow"
  protocol  = "*"
}
