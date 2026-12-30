resource "aws_networkfirewall_rule_group" "missing_definition" {
  capacity = 100
  name     = "missing-definition"
  type     = "STATELESS"
  rule_group {
    rules_source {
      stateless_rules_and_custom_actions {
        stateless_rule {
          priority = 1
        }
      }
    }
  }
}
