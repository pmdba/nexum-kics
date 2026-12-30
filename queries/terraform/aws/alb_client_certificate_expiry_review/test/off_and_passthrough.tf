resource "aws_lb_listener" "off" {
  mutual_authentication {
    mode = "off"
  }
}

resource "aws_lb_listener" "passthrough" {
  mutual_authentication {
    mode = "passthrough"
  }
}
