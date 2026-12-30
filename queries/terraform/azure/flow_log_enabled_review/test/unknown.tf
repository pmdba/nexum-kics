variable "enabled" {}
resource "azurerm_network_watcher_flow_log" "unknown" {
  enabled = var.enabled
}
resource "azurerm_network_watcher_flow_log" "missing" {
}
resource "azurerm_network_watcher_flow_log" "null" {
  enabled = null
}
