variable "auth" {
  type = list(any)
}

resource "aws_lb_listener" "dynamic_auth" {
  dynamic "mutual_authentication" {
    for_each = var.auth
    content {
      mode = mutual_authentication.value.mode
    }
  }
}
