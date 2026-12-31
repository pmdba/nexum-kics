resource "iosxe_logging" "missing_destinations" {}

resource "iosxe_logging" "expression_destinations" {
  ipv4_hosts = var.log_hosts
}

resource "nxos_logging" "null_destinations" {
  remote_destinations = null
}

resource "iosxe_logging" "empty_destinations" {
  ipv4_hosts = []
}

resource "iosxe_logging" "dynamic_destinations" {
  dynamic "ipv4_hosts" {
    for_each = var.log_hosts
    content {
      ipv4_host = ipv4_hosts.value.address
    }
  }
}
