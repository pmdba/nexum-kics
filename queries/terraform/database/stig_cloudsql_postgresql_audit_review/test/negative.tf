resource "google_sql_database_instance" "mysql" {
  database_version = "MYSQL_8_0"
}

resource "google_sql_database_instance" "unknown_engine" {
  database_version = var.database_version
}

resource "aws_db_instance" "unrelated" {
  engine = "postgres"
}
