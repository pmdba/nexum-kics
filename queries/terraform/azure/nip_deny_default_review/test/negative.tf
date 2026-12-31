resource "azurerm_network_security_rule" "deny" {
  access    = "Deny"
  direction = "Inbound"
}

resource "azurerm_storage_account" "unrelated" {
  name                     = "unrelated"
  resource_group_name      = "example"
  location                 = "westus"
  account_tier             = "Standard"
  account_replication_type = "LRS"
}
