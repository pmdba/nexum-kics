resource "azurerm_mssql_database" "explicitly_disabled_tde" {
  name                                 = "disabled-tde"
  transparent_data_encryption_enabled = false
}

resource "azurerm_mssql_database" "default_tde" {
  name = "default-tde"
}

resource "azurerm_mssql_database" "unknown_tde" {
  name                                 = "unknown-tde"
  transparent_data_encryption_enabled = var.tde_enabled
}

resource "azurerm_mssql_database" "null_tde" {
  name                                 = "null-tde"
  transparent_data_encryption_enabled = null
}

resource "google_sql_database_instance" "cmek_declared" {
  name              = "cmek-db"
  encryption_key_name = "projects/example/locations/us/keyRings/db/cryptoKeys/data"
}

resource "google_sql_database_instance" "cmek_omitted" {
  name = "managed-key-db"
}

resource "google_sql_database_instance" "cmek_unknown" {
  name                = "unknown-key-db"
  encryption_key_name = var.encryption_key
}

resource "google_sql_database_instance" "cmek_null" {
  name                = "null-key-db"
  encryption_key_name = null
}

resource "google_compute_instance" "not_a_database" {
  name         = "unrelated"
  machine_type = "example"
}
