resource "aws_lb_listener" "missing_mode" {
  mutual_authentication {
    trust_store_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:truststore/example/1234567890123456"
  }
}
