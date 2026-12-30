resource "azurerm_firewall_policy" "override" {
  name                = "override"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  intrusion_detection {
    mode = "Deny"
    signature_overrides {
      id    = "200000000001"
      state = "Deny"
    }
    signature_overrides {
      id    = "200000000002"
      state = "Off"
    }
  }
}
