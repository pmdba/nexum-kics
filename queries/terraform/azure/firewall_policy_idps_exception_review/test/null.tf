resource "azurerm_firewall_policy" "null_state" {
  name                = "null-state"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  intrusion_detection {
    mode = "Deny"
    signature_overrides {
      id    = "200000000001"
      state = null
    }
  }
}
