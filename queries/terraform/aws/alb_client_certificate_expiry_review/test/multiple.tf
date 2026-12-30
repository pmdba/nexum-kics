resource "aws_lb_listener" "first" {
  mutual_authentication {
    mode = "verify"
    ignore_client_certificate_expiry = true
  }
}

resource "aws_lb_listener" "second" {
  mutual_authentication {
    mode = "verify"
    ignore_client_certificate_expiry = true
  }
}
