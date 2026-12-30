resource "azurerm_firewall_policy" "off" {
  name                = "off"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  intrusion_detection {
    mode = "Off"
  }
}
