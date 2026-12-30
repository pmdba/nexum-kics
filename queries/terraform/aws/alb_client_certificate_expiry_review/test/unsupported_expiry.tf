resource "aws_lb_listener" "unsupported_expiry" {
  mutual_authentication {
    mode = "verify"
    ignore_client_certificate_expiry = "true"
  }
}
