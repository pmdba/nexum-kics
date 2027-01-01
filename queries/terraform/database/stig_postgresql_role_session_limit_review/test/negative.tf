resource "postgresql_role" "non_login_group" {
  name = "app_group"
}

resource "postgresql_role" "explicit_non_login_group" {
  name  = "readonly_group"
  login = false
}

resource "postgresql_database" "not_per_user" {
  name            = "application"
  connection_limit = 25
}

resource "aws_db_instance" "unrelated_engine" {
  engine = "postgres"
}
