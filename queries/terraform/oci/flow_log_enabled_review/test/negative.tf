resource "oci_logging_log" "enabled" {
  display_name = "enabled"
  log_group_id = "example"
  log_type     = "SERVICE"
  is_enabled   = true
  configuration {
    source {
      service     = "flowlogs"
      category    = "all"
      source_type = "OCISERVICE"
      resource    = "example-subnet"
    }
  }
}
