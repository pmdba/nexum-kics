resource "aws_db_instance" "provider_selected" {
  engine = "mysql"
}

resource "aws_db_instance" "expression_version" {
  engine         = "postgres"
  engine_version = var.database_version
}

resource "aws_db_instance" "null_version" {
  engine         = "postgres"
  engine_version = null
}

resource "google_sql_database_instance" "unknown_version" {
  database_version = var.database_version
}

resource "aws_db_instance" "dynamic_version" {
  engine = "postgres"

  dynamic "engine_version" {
    for_each = var.database_versions
    content {
      value = engine_version.value
    }
  }
}
