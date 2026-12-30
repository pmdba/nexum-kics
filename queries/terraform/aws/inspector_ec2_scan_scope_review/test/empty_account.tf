resource "aws_inspector2_enabler" "empty_account" {
  account_ids = []
  resource_types = ["EC2"]
}
