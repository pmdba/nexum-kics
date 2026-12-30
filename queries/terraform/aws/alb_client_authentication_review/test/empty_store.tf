resource "aws_lb_listener" "empty_store" {
  mutual_authentication {
    mode = "verify"
    trust_store_arn = ""
  }
}
