resource "oci_logging_log" "first" {
  display_name = "first"
  log_group_id = "example"
  log_type     = "SERVICE"
  is_enabled   = false
  configuration {
    source {
      service     = "flowlogs"
      category    = "all"
      source_type = "OCISERVICE"
      resource    = "subnet-one"
    }
  }
}

resource "oci_logging_log" "second" {
  display_name = "second"
  log_group_id = "example"
  log_type     = "SERVICE"
  is_enabled   = false
  configuration {
    source {
      service     = "flowlogs"
      category    = "vcn"
      source_type = "OCISERVICE"
      resource    = "subnet-two"
    }
  }
}
