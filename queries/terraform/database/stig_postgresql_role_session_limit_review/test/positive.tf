resource "postgresql_role" "limited_login" {
  name             = "app_user"
  login            = true
  connection_limit = 20
}

resource "postgresql_role" "default_unlimited_login" {
  name  = "legacy_user"
  login = true
}

resource "postgresql_role" "unknown_limit" {
  name             = "templated_user"
  login            = true
  connection_limit = var.connection_limit
}

resource "postgresql_role" "unknown_login" {
  name             = "uncertain_user"
  login            = var.login_enabled
  connection_limit = 10
}

resource "postgresql_role" "dynamic_limit" {
  name  = "dynamic_user"
  login = true

  dynamic "connection_limit" {
    for_each = var.connection_limits
    content {
      value = connection_limit.value
    }
  }

}

resource "postgresql_role" "null_limit" {
  name             = "null_user"
  login            = true
  connection_limit = null
}

resource "postgresql_role" "non_numeric_limit" {
  name             = "text_user"
  login            = true
  connection_limit = "unbounded"
}
