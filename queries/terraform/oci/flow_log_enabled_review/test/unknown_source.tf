variable "service" {
  type = string
}

resource "oci_logging_log" "unknown_source" {
  display_name = "unknown-source"
  log_group_id = "example"
  log_type     = "SERVICE"
  is_enabled   = false
  configuration {
    source {
      service     = var.service
      category    = "all"
      source_type = "OCISERVICE"
      resource    = "example-subnet"
    }
  }
}
