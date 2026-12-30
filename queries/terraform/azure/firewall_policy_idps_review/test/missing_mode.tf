resource "azurerm_firewall_policy" "missing_mode" {
  name                = "missing-mode"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  intrusion_detection {}
}
