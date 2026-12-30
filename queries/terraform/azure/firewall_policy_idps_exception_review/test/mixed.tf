variable "signature_state" {
  type = string
}

variable "parent_policy" {
  type = string
}

resource "azurerm_firewall_policy" "mixed" {
  name                = "mixed"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  base_policy_id      = var.parent_policy
  intrusion_detection {
    mode = "Deny"
    traffic_bypass {
      name     = "example"
      protocol = "TCP"
    }
    signature_overrides {
      id    = "200000000001"
      state = var.signature_state
    }
  }
}
