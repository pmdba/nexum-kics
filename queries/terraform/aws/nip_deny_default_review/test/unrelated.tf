resource "aws_s3_bucket" "unrelated" {
  bucket = "not-a-network-rule"
}
