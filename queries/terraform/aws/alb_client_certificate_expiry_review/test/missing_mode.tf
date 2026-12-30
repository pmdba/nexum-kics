resource "aws_lb_listener" "missing_mode" {
  mutual_authentication {
    ignore_client_certificate_expiry = true
  }
}
