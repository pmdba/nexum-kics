resource "mysql_user" "limited" {
  user                 = "limited"
  max_user_connections = 5
}

resource "mysql_user" "zero" {
  user                 = "zero"
  max_user_connections = 0
}

resource "mysql_user" "omitted" {
  user = "omitted"
}

resource "mysql_user" "expression" {
  user                 = "expression"
  max_user_connections = var.limit
}

resource "mysql_user" "null_limit" {
  user                 = "null"
  max_user_connections = null
}

resource "mysql_user" "dynamic_limit" {
  user = "dynamic"
  dynamic "max_user_connections" {
    for_each = var.limits
    content {
      value = max_user_connections.value
    }
  }
}
