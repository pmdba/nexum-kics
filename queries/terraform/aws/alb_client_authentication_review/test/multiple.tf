resource "aws_lb_listener" "first" {
  mutual_authentication {
    mode = "off"
  }
}

resource "aws_lb_listener" "second" {
  mutual_authentication {
    mode = "passthrough"
  }
}
