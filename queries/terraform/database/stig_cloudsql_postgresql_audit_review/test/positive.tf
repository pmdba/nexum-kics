resource "google_sql_database_instance" "postgres_flags" {
  database_version = "POSTGRES_15"
  settings {
    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }
    database_flags {
      name  = "pgaudit.log"
      value = "all,-role"
    }
  }
}

resource "google_sql_database_instance" "one_flag" {
  database_version = "POSTGRES_16"
  settings {
    database_flags {
      name  = "pgaudit.log"
      value = var.audit_classes
    }
  }
}

resource "google_sql_database_instance" "no_flags" {
  database_version = "POSTGRES_17"
  settings {
    tier = "db-custom-2-7680"
  }
}

resource "google_sql_database_instance" "dynamic_flags" {
  database_version = "POSTGRES_14"
  settings {
    dynamic "database_flags" {
      for_each = var.flags
      content {
        name  = database_flags.value.name
        value = database_flags.value.value
      }
    }
  }
}

resource "google_sql_database_instance" "duplicate_flags" {
  database_version = "POSTGRES_15"
  settings {
    database_flags {
      name  = "pgaudit.log"
      value = "read"
    }
    database_flags {
      name  = "pgaudit.log"
      value = "write"
    }
  }
}

resource "google_sql_database_instance" "unknown_name" {
  database_version = "POSTGRES_15"
  settings {
    database_flags {
      name  = var.flag_name
      value = "on"
    }
  }
}

resource "google_sql_database_instance" "null_and_missing" {
  database_version = "POSTGRES_15"
  settings {
    database_flags {
      name  = "pgaudit.log"
      value = null
    }
    database_flags {
      name = "cloudsql.enable_pgaudit"
    }
  }
}

resource "google_sql_database_instance" "dynamic_settings" {
  database_version = "POSTGRES_15"
  dynamic "settings" {
    for_each = var.settings
    content {
      tier = settings.value.tier
    }
  }
}
