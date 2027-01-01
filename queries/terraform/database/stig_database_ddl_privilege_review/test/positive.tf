resource "postgresql_grant" "schema_create" {
  database    = "app"
  role        = "developer"
  object_type = "schema"
  privileges  = ["CREATE"]
}

resource "postgresql_grant" "table_select_only" {
  database    = "app"
  role        = "reader"
  object_type = "table"
  privileges  = ["SELECT"]
}

resource "postgresql_grant" "broad_all" {
  database    = "app"
  role        = "broad_role"
  object_type = "database"
  privileges  = ["ALL"]
}

resource "postgresql_grant" "unknown_privileges" {
  database    = "app"
  role        = "dynamic_role"
  object_type = "table"
  privileges  = var.privileges
}

resource "mysql_grant" "routine_ddl" {
  user       = "routine_admin"
  host       = "%"
  database   = "app"
  privileges = ["CREATE ROUTINE", "ALTER ROUTINE"]
}

resource "mysql_grant" "select_only" {
  user       = "reader"
  host       = "%"
  database   = "app"
  privileges = ["SELECT"]
}

resource "mysql_grant" "null_privileges" {
  user       = "unknown"
  host       = "%"
  database   = "app"
  privileges = null
}

resource "mysql_grant" "role_assignment" {
  user     = "application"
  host     = "%"
  database = "app"
  roles    = ["reporting"]
}

resource "mysql_grant" "unknown_role_assignment" {
  user     = "template_user"
  host     = "%"
  database = "app"
  roles    = var.roles
}

resource "mysql_grant" "null_role_assignment" {
  user     = "null_user"
  host     = "%"
  database = "app"
  roles    = null
}

resource "mysql_grant" "missing_privileges" {
  user     = "unknown_grant"
  host     = "%"
  database = "app"
}
