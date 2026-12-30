variable "type" {
  type = string
}

resource "aws_inspector2_enabler" "unknown_item" {
  account_ids = ["123456789012"]
  resource_types = ["ECR", var.type]
}
