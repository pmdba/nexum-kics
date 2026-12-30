resource "azurerm_network_security_rule" "specific" {
  direction = "Inbound"
  access    = "Allow"
  protocol  = "Tcp"
}
resource "azurerm_network_security_rule" "deny" {
  direction = "Outbound"
  access    = "Deny"
  protocol  = "*"
}
resource "unrelated" "example" {
  protocol = "*"
}
