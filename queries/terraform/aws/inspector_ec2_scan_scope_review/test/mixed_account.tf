variable "account_id" {
  type = string
}

resource "aws_inspector2_enabler" "mixed_account" {
  account_ids = ["123456789012", var.account_id]
  resource_types = ["EC2"]
}
