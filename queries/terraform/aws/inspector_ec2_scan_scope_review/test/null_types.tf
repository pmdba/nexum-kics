resource "aws_inspector2_enabler" "null_types" {
  account_ids = ["123456789012"]
  resource_types = null
}
