resource "azurerm_firewall_policy" "null" {
  name                = "null"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  intrusion_detection {
    mode = null
  }
}
