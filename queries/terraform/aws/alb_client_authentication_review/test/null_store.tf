resource "aws_lb_listener" "null_store" {
  mutual_authentication {
    mode = "verify"
    trust_store_arn = null
  }
}
