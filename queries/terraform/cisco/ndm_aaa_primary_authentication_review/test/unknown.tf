resource "iosxe_aaa_authentication" "missing_logins" {}

resource "iosxe_aaa_authentication" "expression_group" {
  logins = [{
    name     = "default"
    a1_group = var.primary_auth_group
  }]
}

resource "iosxe_aaa_authentication" "null_logins" {
  logins = null
}

resource "iosxe_aaa_authentication" "dynamic_logins" {
  dynamic "logins" {
    for_each = var.login_methods
    content {
      name     = logins.value.name
      a1_group = logins.value.group
    }
  }
}
