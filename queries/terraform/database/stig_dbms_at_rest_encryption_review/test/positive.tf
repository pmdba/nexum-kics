resource "aws_db_instance" "encrypted_postgres" {
  engine           = "postgres"
  storage_encrypted = true
}

resource "aws_rds_cluster" "explicitly_unencrypted" {
  engine           = "aurora-mysql"
  storage_encrypted = false
}

resource "aws_db_instance" "unknown_encryption" {
  engine            = "mysql"
  storage_encrypted = var.storage_encrypted
}

resource "aws_rds_cluster" "omitted_encryption" {
  engine = "aurora-postgresql"
}

resource "aws_db_instance" "null_encryption" {
  engine            = "mysql"
  storage_encrypted = null
}

resource "aws_rds_cluster" "dynamic_encryption" {
  engine = "aurora-mysql"

  dynamic "storage_encrypted" {
    for_each = var.encryption_values
    content {
      value = storage_encrypted.value
    }
  }

  resource "aws_db_instance" "non_boolean_encryption" {
    engine            = "mysql"
    storage_encrypted = "sometimes"
  }
}
