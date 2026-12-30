variable "ignore_expiry" {
  type = bool
}

resource "aws_lb_listener" "unknown_expiry" {
  mutual_authentication {
    mode = "verify"
    ignore_client_certificate_expiry = var.ignore_expiry
  }
}
