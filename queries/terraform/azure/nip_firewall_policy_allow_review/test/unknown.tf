resource "azurerm_firewall_policy_rule_collection_group" "unknown_action" {
  name               = "unknown"
  firewall_policy_id = "/subscriptions/example"
  priority           = 100
  network_rule_collection {
    name     = "unknown-action"
    priority = 100
    action   = var.action
  }
}

resource "azurerm_firewall_policy_rule_collection_group" "missing_action" {
  name               = "missing"
  firewall_policy_id = "/subscriptions/example"
  priority           = 200
  application_rule_collection {
    name     = "missing-action"
    priority = 100
  }
}
