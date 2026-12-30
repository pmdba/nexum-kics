resource "azurerm_firewall_policy_rule_collection_group" "dynamic" {
  name               = "dynamic"
  firewall_policy_id = "/subscriptions/example"
  priority           = 100
  dynamic "network_rule_collection" {
    for_each = var.collections
    content {
      name     = network_rule_collection.value.name
      priority = network_rule_collection.value.priority
      action   = network_rule_collection.value.action
    }
  }
}
