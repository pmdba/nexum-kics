resource "azurerm_firewall_policy" "deny" {
  name                = "deny"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  intrusion_detection {
    mode = "Deny"
  }
}
