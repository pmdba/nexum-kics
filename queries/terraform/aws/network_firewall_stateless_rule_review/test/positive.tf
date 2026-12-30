resource "aws_networkfirewall_rule_group" "pass" {
  capacity = 100
  name     = "pass"
  type     = "STATELESS"
  rule_group {
    rules_source {
      stateless_rules_and_custom_actions {
        stateless_rule {
          priority = 1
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
