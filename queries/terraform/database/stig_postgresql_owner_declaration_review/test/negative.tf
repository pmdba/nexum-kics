resource "postgresql_role" "unrelated_role" {
  name  = "db_owner"
  login = true
}
