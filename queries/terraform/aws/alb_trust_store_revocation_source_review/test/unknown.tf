variable "store" {}
variable "bucket" {}
variable "key" {}
variable "version" {}
resource "aws_lb_trust_store_revocation" "expressions" {
  trust_store_arn               = var.store
  revocations_s3_bucket         = var.bucket
  revocations_s3_key            = var.key
  revocations_s3_object_version = var.version
}
resource "aws_lb_trust_store_revocation" "missing" {}
resource "aws_lb_trust_store_revocation" "nulls" {
  trust_store_arn               = null
  revocations_s3_bucket         = null
  revocations_s3_key            = null
  revocations_s3_object_version = null
}
resource "aws_lb_trust_store_revocation" "empty" {
  trust_store_arn               = ""
  revocations_s3_bucket         = ""
  revocations_s3_key            = ""
  revocations_s3_object_version = ""
}
resource "aws_lb_trust_store_revocation" "explicit_version" {
  trust_store_arn               = "arn:aws:elasticloadbalancing:us-east-1:123456789012:truststore/example/abcd"
  revocations_s3_bucket         = "example-revocations"
  revocations_s3_key            = "revocations.crl"
  revocations_s3_object_version = "version-id"
}
resource "aws_lb_trust_store_revocation" "interpolated" {
  trust_store_arn       = "arn:${var.store}"
  revocations_s3_bucket = "bucket-${var.bucket}"
  revocations_s3_key    = "folder/${var.key}"
}
