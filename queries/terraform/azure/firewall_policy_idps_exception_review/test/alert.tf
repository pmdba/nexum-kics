resource "azurerm_firewall_policy" "alert" {
  name                = "alert"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  intrusion_detection {
    mode = "Deny"
    signature_overrides {
      id    = "200000000001"
      state = "Alert"
    }
  }
}
