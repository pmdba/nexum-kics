resource "aws_lb_listener" "invalid_off" {
  mutual_authentication {
    mode = "off"
    trust_store_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:truststore/example/1234567890123456"
  }
}
