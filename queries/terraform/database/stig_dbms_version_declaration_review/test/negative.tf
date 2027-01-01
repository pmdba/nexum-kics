resource "aws_s3_bucket" "unrelated" {
  bucket = "not-a-database"
}

resource "azurerm_mssql_server" "not_engine_versioned" {
  version = "12.0"
}

