variable "bypasses" {
  type = list(string)
}

resource "azurerm_firewall_policy" "dynamic" {
  name                = "dynamic"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  intrusion_detection {
    mode = "Deny"
    dynamic "traffic_bypass" {
      for_each = var.bypasses
      content {
        name     = traffic_bypass.value
        protocol = "TCP"
      }
    }
  }
}
