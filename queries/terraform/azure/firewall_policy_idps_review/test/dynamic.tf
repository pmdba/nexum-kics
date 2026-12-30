variable "idps_modes" {
  type = list(string)
}

resource "azurerm_firewall_policy" "dynamic" {
  name                = "dynamic"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  dynamic "intrusion_detection" {
    for_each = var.idps_modes
    content {
      mode = intrusion_detection.value
    }
  }
}
