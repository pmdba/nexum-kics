variable "auth" {
  type = list(any)
}

resource "aws_lb_listener" "dynamic_mixed" {
  mutual_authentication {
    mode = "verify"
    trust_store_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:truststore/example/1234567890123456"
  }
  dynamic "mutual_authentication" {
    for_each = var.auth
    content {
      mode = mutual_authentication.value.mode
    }
  }
}
