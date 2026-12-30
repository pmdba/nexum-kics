variable "signature_state" {
  type = string
}

resource "azurerm_firewall_policy" "unknown" {
  name                = "unknown"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  intrusion_detection {
    mode = "Deny"
    signature_overrides {
      id    = "200000000001"
      state = var.signature_state
    }
  }
}
