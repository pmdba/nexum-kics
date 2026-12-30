resource "aws_lb_listener" "passthrough" {
  mutual_authentication {
    mode = "passthrough"
  }
}
