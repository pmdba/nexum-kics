resource "azurerm_firewall_policy" "inherited" {
  name                = "inherited"
  resource_group_name = "example"
  location            = "eastus"
  sku                 = "Premium"
  base_policy_id      = "/subscriptions/example/resourceGroups/example/providers/Microsoft.Network/firewallPolicies/parent"
  intrusion_detection {
    mode = "Off"
  }
}
