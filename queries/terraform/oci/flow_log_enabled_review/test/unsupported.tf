resource "oci_logging_log" "unsupported" {
  display_name = "unsupported"
  log_group_id = "example"
  log_type     = "SERVICE"
  is_enabled   = "missing"
  configuration {
    source {
      service     = "flowlogs"
      category    = "all"
      source_type = "OCISERVICE"
      resource    = "example-subnet"
    }
  }
}
