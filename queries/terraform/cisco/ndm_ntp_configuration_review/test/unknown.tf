resource "iosxe_ntp" "missing_settings" {}

resource "iosxe_ntp" "expression_settings" {
  authenticate = var.ntp_authentication
  servers      = var.time_sources
}

resource "nxos_ntp" "null_settings" {
  authentication_state = null
  servers              = null
}

resource "iosxe_ntp" "dynamic_sources" {
  dynamic "servers" {
    for_each = var.time_sources
    content {
      ip_address = servers.value.address
    }
  }
}
