resource "azurerm_network_security_rule" "allow_inbound" {
  name                        = "allow-inbound-review"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "443"
  source_address_prefix       = "10.0.0.0/8"
  destination_address_prefix  = "*"
  resource_group_name         = "example"
  network_security_group_name = "example"
}

resource "azurerm_network_security_group" "inline" {
  name                = "inline-review"
  location            = "westus"
  resource_group_name = "example"
  security_rule {
    name                       = "allow-outbound-review"
    priority                   = 200
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}
