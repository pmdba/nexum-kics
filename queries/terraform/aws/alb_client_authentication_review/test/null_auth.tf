resource "aws_lb_listener" "null_auth" {
  mutual_authentication = null
}
