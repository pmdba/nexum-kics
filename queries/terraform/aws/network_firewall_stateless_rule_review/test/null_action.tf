resource "aws_networkfirewall_rule_group" "null_action" {
  capacity = 100
  name     = "null-action"
  type     = "STATELESS"
  rule_group {
    rules_source {
      stateless_rules_and_custom_actions {
        stateless_rule {
          priority = 1
          rule_definition {
            actions = null
            match_attributes {
              protocols = [6]
            }
          }
        }
      }
    }
  }
}
