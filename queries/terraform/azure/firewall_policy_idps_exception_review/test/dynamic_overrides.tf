variable "signature_ids" {
  type = list(string)
}

resource "azurerm_firewall_policy" "dynamic_overrides" {
  name                = "dynamic-overrides"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  intrusion_detection {
    mode = "Deny"
    dynamic "signature_overrides" {
      for_each = var.signature_ids
      content {
        id    = signature_overrides.value
        state = "Off"
      }
    }
  }
}
