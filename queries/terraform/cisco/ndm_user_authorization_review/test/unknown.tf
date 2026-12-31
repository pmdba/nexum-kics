resource "iosxe_username" "missing" {
  name = "unknown"
}

resource "iosxe_username" "expression" {
  name      = "templated"
  privilege = var.user_privilege
}

resource "iosxe_username" "null" {
  name      = "null"
  privilege = null
}

resource "iosxe_username" "dynamic_instances" {
  for_each  = var.users
  name      = each.key
  privilege = each.value
}
