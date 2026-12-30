variable "mode" {
  type = string
}

resource "aws_lb_listener" "unknown_mode" {
  mutual_authentication {
    mode = var.mode
    ignore_client_certificate_expiry = false
  }
}
