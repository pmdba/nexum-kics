variable "auth" {
  type = any
}

resource "aws_lb_listener" "unknown_auth" {
  mutual_authentication = var.auth
}
