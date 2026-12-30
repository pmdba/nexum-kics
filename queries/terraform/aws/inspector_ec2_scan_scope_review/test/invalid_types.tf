resource "aws_inspector2_enabler" "invalid_types" {
  account_ids = ["123456789012"]
  resource_types = ["INVALID"]
}
