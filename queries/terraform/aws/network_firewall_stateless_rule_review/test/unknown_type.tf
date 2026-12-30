variable "rule_type" {
  type = string
}

resource "aws_networkfirewall_rule_group" "unknown_type" {
  capacity = 100
  name     = "unknown-type"
  type     = var.rule_type
}
