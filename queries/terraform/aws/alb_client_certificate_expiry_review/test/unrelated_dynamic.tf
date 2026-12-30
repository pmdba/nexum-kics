variable "actions" {
  type = list(any)
}

resource "aws_lb_listener" "unrelated_dynamic" {
  dynamic "default_action" {
    for_each = var.actions
    content {
      type = default_action.value.type
    }
  }
}
