resource "aws_inspector2_enabler" "invalid_account" {
  account_ids = ["invalid"]
  resource_types = ["EC2"]
}
