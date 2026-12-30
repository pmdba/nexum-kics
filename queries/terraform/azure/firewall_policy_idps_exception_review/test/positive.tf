resource "azurerm_firewall_policy" "bypass" {
  name                = "bypass"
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
