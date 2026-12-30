resource "aws_lb_listener" "null_expiry" {
  mutual_authentication {
    mode = "verify"
    ignore_client_certificate_expiry = null
  }
}
