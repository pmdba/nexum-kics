resource "aws_lb_listener" "repeated_auth" {
  mutual_authentication {
    mode = "verify"
    ignore_client_certificate_expiry = false
  }
  mutual_authentication {
    mode = "verify"
    ignore_client_certificate_expiry = true
  }
}
