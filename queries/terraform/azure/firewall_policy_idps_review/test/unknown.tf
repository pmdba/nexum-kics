variable "idps_mode" {
  type = string
}

resource "azurerm_firewall_policy" "unknown" {
  name                = "unknown"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  intrusion_detection {
    mode = var.idps_mode
  }
}
