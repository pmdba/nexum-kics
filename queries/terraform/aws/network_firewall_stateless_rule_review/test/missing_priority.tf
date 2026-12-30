resource "aws_networkfirewall_rule_group" "missing_priority" {
  capacity = 100
  name     = "missing-priority"
  type     = "STATELESS"
  rule_group {
    rules_source {
      stateless_rules_and_custom_actions {
        stateless_rule {
          rule_definition {
            actions = ["aws:pass"]
            match_attributes {
              protocols = [6]
            }
          }
        }
      }
    }
  }
}
