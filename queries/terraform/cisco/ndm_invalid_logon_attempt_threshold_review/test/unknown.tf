resource "iosxe_aaa" "missing_threshold" {}

resource "iosxe_aaa" "null_threshold" {
  local_authentication_max_fail_attempts = null
}

resource "iosxe_aaa" "expression_threshold" {
  local_authentication_max_fail_attempts = var.max_fail_attempts
}

resource "iosxe_aaa" "dynamic_unrelated_block" {
  dynamic "group_server_radius" {
    for_each = var.radius_groups
    content {
      name = group_server_radius.value.name
    }
  }
}
