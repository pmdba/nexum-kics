resource "aws_lb_listener" "no_mutual_auth" {
  protocol = "HTTPS"
}

resource "aws_other_resource" "unrelated" {
  mutual_authentication {
    mode = "verify"
    ignore_client_certificate_expiry = true
  }
}
