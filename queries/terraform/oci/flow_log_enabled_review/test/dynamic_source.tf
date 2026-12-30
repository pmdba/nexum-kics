variable "sources" {
  type = list(string)
}

resource "oci_logging_log" "dynamic_source" {
  display_name = "dynamic-source"
  log_group_id = "example"
  log_type     = "SERVICE"
  is_enabled   = false
  configuration {
    dynamic "source" {
      for_each = var.sources
      content {
        service     = source.value
        category    = "all"
        source_type = "OCISERVICE"
        resource    = "example-subnet"
      }
    }
  }
}
