resource "aws_lb_listener" "no_auth_block" {
  protocol = "HTTPS"
}

resource "aws_other_resource" "unrelated" {
  mutual_authentication {
    mode = "off"
  }
}
