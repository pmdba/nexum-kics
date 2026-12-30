resource "aws_lb_trust_store_revocation" "source" {
  trust_store_arn       = "arn:aws:elasticloadbalancing:us-east-1:123456789012:truststore/example/abcd"
  revocations_s3_bucket = "example-revocations"
  revocations_s3_key    = "revocations.crl"
}
