resource "oci_logging_log" "other_service" {
  display_name = "other"
  log_group_id = "example"
  log_type     = "SERVICE"
  is_enabled   = false
  configuration {
    source {
      service     = "objectstorage"
      category    = "write"
      source_type = "OCISERVICE"
      resource    = "example"
    }
  }
}

resource "oci_core_subnet" "other_resource" {
  display_name = "example"
}
