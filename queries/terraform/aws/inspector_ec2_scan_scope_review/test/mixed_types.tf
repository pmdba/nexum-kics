variable "type" {
  type = string
}

resource "aws_inspector2_enabler" "mixed_types" {
  account_ids = ["123456789012"]
  resource_types = ["EC2", var.type]
}
