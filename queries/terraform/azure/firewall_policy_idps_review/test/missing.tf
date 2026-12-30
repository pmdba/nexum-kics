resource "azurerm_firewall_policy" "missing" {
  name                = "missing"
  resource_group_name = "example"
  location            = "eastus"
}
