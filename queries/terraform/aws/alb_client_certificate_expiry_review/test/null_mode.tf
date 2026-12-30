resource "aws_lb_listener" "null_mode" {
  mutual_authentication {
    mode = null
  }
}
