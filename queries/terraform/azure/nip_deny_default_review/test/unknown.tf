resource "azurerm_network_security_rule" "unknown" {
  name                        = "unknown"
  priority                    = 100
  direction                   = var.direction
  access                      = var.access
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
  resource_group_name         = "example"
  network_security_group_name = "example"
}

resource "azurerm_network_security_group" "unknown_inline" {
  name                = "unknown-inline"
  location            = "westus"
  resource_group_name = "example"
  security_rule {
    name                       = "null-access"
    priority                   = 100
    direction                  = "Inbound"
    access                     = null
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}
