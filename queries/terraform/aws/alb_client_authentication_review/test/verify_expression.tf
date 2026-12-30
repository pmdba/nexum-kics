variable "store_arn" {
  type = string
}

resource "aws_lb_listener" "verify_expression" {
  mutual_authentication {
    mode = "verify"
    trust_store_arn = var.store_arn
  }
}
