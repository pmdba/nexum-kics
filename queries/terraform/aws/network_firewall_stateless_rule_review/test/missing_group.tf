resource "aws_networkfirewall_rule_group" "missing_group" {
  capacity = 100
  name     = "missing-group"
  type     = "STATELESS"
}
