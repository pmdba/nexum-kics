resource "aws_db_instance" "postgres_primary" {
  engine         = "postgres"
  engine_version = "16.4"
}

resource "aws_rds_cluster" "aurora_mysql" {
  engine         = "aurora-mysql"
  engine_version = "8.0.mysql_aurora.3.08.0"
}

resource "azurerm_postgresql_flexible_server" "postgres_flexible" {
  version = "16"
}

resource "google_sql_database_instance" "mysql_cloud_sql" {
  database_version = "MYSQL_8_4"
}

resource "oci_database_autonomous_database" "oracle_autonomous" {
  db_version = "19c"
}
