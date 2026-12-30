resource "azurerm_network_watcher_flow_log" "enabled" {
  enabled = true
}
resource "unrelated" "example" {
  enabled = false
}
