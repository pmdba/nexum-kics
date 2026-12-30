resource "azurerm_firewall_policy" "first" {
  name                = "first"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  intrusion_detection {
    mode = "Deny"
    traffic_bypass {
      name     = "example"
      protocol = "TCP"
    }
  }
}

resource "azurerm_firewall_policy" "second" {
  name                = "second"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  intrusion_detection {
    mode = "Deny"
    signature_overrides {
      id    = "200000000001"
      state = "Off"
    }
  }
}
