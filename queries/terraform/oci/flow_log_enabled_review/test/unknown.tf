variable "enabled" {
  type = bool
}

resource "oci_logging_log" "unknown" {
  display_name = "unknown"
  log_group_id = "example"
  log_type     = "SERVICE"
  is_enabled   = var.enabled
  configuration {
    source {
      service     = "flowlogs"
      category    = "all"
      source_type = "OCISERVICE"
      resource    = "example-subnet"
    }
  }
}
