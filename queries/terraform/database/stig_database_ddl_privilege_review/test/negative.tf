resource "postgresql_role" "unrelated_role" {
  name  = "reader"
  login = true
}
