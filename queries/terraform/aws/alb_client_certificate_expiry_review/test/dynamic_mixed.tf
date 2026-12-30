variable "auth" {
  type = list(any)
}

resource "aws_lb_listener" "dynamic_mixed" {
  mutual_authentication {
    mode = "verify"
    ignore_client_certificate_expiry = false
  }
  dynamic "mutual_authentication" {
    for_each = var.auth
    content {
      mode = mutual_authentication.value.mode
    }
  }
}
