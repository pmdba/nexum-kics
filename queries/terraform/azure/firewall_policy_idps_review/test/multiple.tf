variable "parent_policy_id" {
  type = string
}

resource "azurerm_firewall_policy" "multiple_deny" {
  name                = "multiple-deny"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  intrusion_detection {
    mode = "Deny"
  }
}

resource "azurerm_firewall_policy" "multiple_alert" {
  name                = "multiple-alert"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  base_policy_id      = var.parent_policy_id
  intrusion_detection {
    mode = "Alert"
  }
}
