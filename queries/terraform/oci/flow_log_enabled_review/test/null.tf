resource "oci_logging_log" "null" {
  display_name = "null"
  log_group_id = "example"
  log_type     = "SERVICE"
  is_enabled   = null
  configuration {
    source {
      service     = "flowlogs"
      category    = "all"
      source_type = "OCISERVICE"
      resource    = "example-subnet"
    }
  }
}
