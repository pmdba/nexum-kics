resource "aws_db_instance" "iam_auth_enabled" {
  iam_database_authentication_enabled = true
}

resource "aws_rds_cluster" "iam_auth_disabled" {
  iam_database_authentication_enabled = false
}

resource "aws_db_instance" "iam_auth_omitted" {
  engine = "postgres"
}

resource "aws_rds_cluster" "iam_auth_unknown" {
  iam_database_authentication_enabled = var.iam_authentication
}

resource "aws_db_instance" "iam_auth_null" {
  iam_database_authentication_enabled = null
}

resource "azurerm_mssql_database" "unrelated_sql_service" {
  name = "not-an-rds-resource"
}
