resource "aws_lb_listener" "invalid_off" {
  mutual_authentication {
    mode = "off"
    ignore_client_certificate_expiry = true
  }
}
