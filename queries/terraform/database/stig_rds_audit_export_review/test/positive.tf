resource "aws_db_instance" "postgres_audit" {
  engine                         = "postgres"
  enabled_cloudwatch_logs_exports = ["postgresql", "upgrade"]
}

resource "aws_rds_cluster" "aurora_mysql_audit" {
  engine                         = "aurora-mysql"
  enabled_cloudwatch_logs_exports = ["audit", "error", "slowquery"]
}

resource "aws_db_instance" "unknown_exports" {
  engine                         = "mysql"
  enabled_cloudwatch_logs_exports = var.log_types
}

resource "aws_rds_cluster" "omitted_exports" {
  engine = "aurora-postgresql"
}

resource "aws_db_instance" "empty_exports" {
  engine                         = "postgres"
  enabled_cloudwatch_logs_exports = []
}

resource "aws_db_instance" "null_exports" {
  engine                          = "postgres"
  enabled_cloudwatch_logs_exports = null
}

resource "aws_rds_cluster" "dynamic_exports" {
  engine = "aurora-postgresql"

  dynamic "enabled_cloudwatch_logs_exports" {
    for_each = var.log_types
    content {
      value = enabled_cloudwatch_logs_exports.value
    }
  }

  resource "aws_db_instance" "non_string_export" {
    engine                          = "postgres"
    enabled_cloudwatch_logs_exports = [1]
  }
}
