resource "oci_logging_log" "disabled" {
  display_name = "disabled"
  log_group_id = "example"
  log_type     = "SERVICE"
  is_enabled   = false
  configuration {
    source {
      service     = "flowlogs"
      category    = "all"
      source_type = "OCISERVICE"
      resource    = "example-subnet"
    }
  }
}
