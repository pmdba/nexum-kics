resource "azurerm_firewall_policy" "alert" {
  name                = "alert"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  intrusion_detection {
    mode = "Alert"
  }
}
