resource "aws_lb_listener" "repeated" {
  mutual_authentication {
    mode = "verify"
  }
  mutual_authentication {
    mode = "off"
  }
}
