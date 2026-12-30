resource "azurerm_firewall_policy" "no_detection" {
  name                = "no-detection"
  resource_group_name = "example"
  location            = "eastus"
}
