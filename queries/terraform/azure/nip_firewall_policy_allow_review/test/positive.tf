resource "azurerm_firewall_policy_rule_collection_group" "allow_network" {
  name               = "network-allow"
  firewall_policy_id = "/subscriptions/example"
  priority           = 100
  network_rule_collection {
    name     = "allow-web"
    priority = 100
    action   = "Allow"
    rule {
      name                  = "web"
      protocols             = ["TCP"]
      source_addresses      = ["10.0.0.0/8"]
      destination_addresses = ["192.0.2.0/24"]
      destination_ports     = ["443"]
    }
  }
}

resource "azurerm_firewall_policy_rule_collection_group" "allow_application" {
  name               = "application-allow"
  firewall_policy_id = "/subscriptions/example"
  priority           = 200
  application_rule_collection {
    name     = "allow-app"
    priority = 100
    action   = "Allow"
    rule {
      name             = "app"
      source_addresses = ["10.0.0.0/8"]
      protocols {
        type = "Https"
        port = 443
      }
    }
  }
}
