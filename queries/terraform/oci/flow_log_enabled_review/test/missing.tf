resource "oci_logging_log" "missing" {
  display_name = "missing"
  log_group_id = "example"
  log_type     = "SERVICE"
  configuration {
    source {
      service     = "flowlogs"
      category    = "all"
      source_type = "OCISERVICE"
      resource    = "example-subnet"
    }
  }
}
