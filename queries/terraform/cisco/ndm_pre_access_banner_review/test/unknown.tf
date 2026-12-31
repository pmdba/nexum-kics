resource "iosxe_banner" "missing" {}

resource "iosxe_banner" "null" {
  login_banner = null
}

resource "iosxe_banner" "expression" {
  login_banner = var.login_banner
}

resource "iosxe_banner" "dynamic_instances" {
  for_each     = var.login_banners
  login_banner = each.value
}
