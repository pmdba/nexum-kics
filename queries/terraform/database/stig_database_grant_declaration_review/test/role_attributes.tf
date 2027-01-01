resource "postgresql_role" "superuser_enabled" {
  name      = "db_admin"
  superuser = true
}

resource "postgresql_role" "database_creation_enabled" {
  name            = "db_builder"
  create_database = true
}

resource "postgresql_role" "unknown_role_creation" {
  name        = "role_builder"
  create_role = var.allow_role_admin
}

resource "postgresql_role" "null_superuser" {
  name      = "unknown_admin"
  superuser = null
}

resource "postgresql_role" "non_superuser" {
  name      = "ordinary_role"
  superuser = false
}
