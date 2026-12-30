variable "detections" {
  type = list(string)
}

resource "azurerm_firewall_policy" "dynamic_outer" {
  name                = "dynamic-outer"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  dynamic "intrusion_detection" {
    for_each = var.detections
    content {
      mode = intrusion_detection.value
    }
  }
}
