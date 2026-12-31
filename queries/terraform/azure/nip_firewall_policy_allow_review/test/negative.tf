resource "azurerm_firewall_policy_rule_collection_group" "deny_only" {
  name               = "deny"
  firewall_policy_id = "/subscriptions/example"
  priority           = 100
  network_rule_collection {
    name     = "deny-web"
    priority = 100
    action   = "Deny"
  }
  nat_rule_collection {
    name     = "dnat"
    priority = 200
    action   = "Dnat"
  }
}

resource "azurerm_network_security_group" "unrelated" {
  name                = "not-a-firewall-policy-rule-group"
  location            = "westus"
  resource_group_name = "example"
}
