resource "postgresql_grant" "explicit_privileges" {
  database    = "app"
  role        = "reader"
  object_type = "table"
  privileges  = ["SELECT", "UPDATE"]
}

resource "mysql_grant" "mysql_privileges" {
  user       = "app_user"
  host       = "%"
  database   = "app"
  privileges = ["SELECT", "INSERT"]
}

resource "postgresql_grant" "empty_privileges" {
  database    = "app"
  role        = "revoked"
  object_type = "schema"
  privileges  = []
}

resource "postgresql_grant" "expression_privileges" {
  database    = "app"
  role        = "templated"
  object_type = "table"
  privileges  = var.privileges
}

resource "postgresql_grant" "null_privileges" {
  database    = "app"
  role        = "null_value"
  object_type = "table"
  privileges  = null
}

resource "postgresql_grant" "missing_privileges" {
  database    = "app"
  role        = "omitted"
  object_type = "table"
}

resource "mysql_grant" "role_membership" {
  role     = "application"
  database = "app"
  roles    = ["reporting"]
}

resource "postgresql_grant_role" "role_membership" {
  role       = "app_user"
  grant_role = "read_only"
}

resource "postgresql_grant_role" "unknown_membership" {
  role       = var.user_role
  grant_role = "admin_group"
}

resource "postgresql_role" "role_membership" {
  name  = "application"
  roles = ["read_only", "monitoring"]
}

resource "postgresql_role" "unknown_role_membership" {
  name  = "templated_membership"
  roles = var.inherited_roles
}
