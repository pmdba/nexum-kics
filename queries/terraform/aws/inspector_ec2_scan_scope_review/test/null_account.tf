resource "aws_inspector2_enabler" "null_account" {
  account_ids = null
  resource_types = ["EC2"]
}
