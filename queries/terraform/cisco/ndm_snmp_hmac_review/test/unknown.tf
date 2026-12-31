resource "iosxe_snmp_server" "missing_users" {}

resource "iosxe_snmp_server" "expression_algorithm" {
  users = [{
    username          = "dynamic-algorithm"
    v3_auth_algorithm = var.snmp_algorithm
  }]
}

resource "iosxe_snmp_server" "null_users" {
  users = null
}

resource "nxos_snmp" "null_users" {
  local_users = null
}

resource "iosxe_snmp_server" "dynamic_users" {
  dynamic "users" {
    for_each = var.snmp_users
    content {
      username          = users.value.name
      v3_auth_algorithm = users.value.algorithm
    }
  }
}
