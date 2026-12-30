resource "aws_networkfirewall_rule_group" "multiple" {
  capacity = 100
  name     = "multiple"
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
        stateless_rule {
          priority = 2
          rule_definition {
            actions = ["aws:forward_to_sfe"]
            match_attributes {
              protocols = [17]
            }
          }
        }
        stateless_rule {
          priority = 3
          rule_definition {
            actions = ["aws:pass"]
            match_attributes {
              protocols = [1]
            }
          }
        }
      }
    }
  }
}
