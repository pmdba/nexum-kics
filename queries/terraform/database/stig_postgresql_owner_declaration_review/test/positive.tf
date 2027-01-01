resource "postgresql_database" "explicit_database_owner" {
  name  = "app"
  owner = "db_owner"
}

resource "postgresql_schema" "explicit_schema_owner" {
  name  = "reporting"
  owner = "schema_owner"
}

resource "postgresql_database" "unknown_owner" {
  name  = "templated"
  owner = var.database_owner
}

resource "postgresql_schema" "null_owner" {
  name  = "null_owner"
  owner = null
}

resource "postgresql_database" "missing_owner" {
  name = "defaulted"
}
