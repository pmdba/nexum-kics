resource "aws_lb_listener" "unsupported_mode" {
  mutual_authentication {
    mode = "other"
  }
}
