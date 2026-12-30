variable "action" {
  type = string
}

resource "aws_networkfirewall_rule_group" "unknown" {
  capacity = 100
  name     = "unknown"
  type     = "STATELESS"
  rule_group {
    rules_source {
      stateless_rules_and_custom_actions {
        stateless_rule {
          priority = 1
          rule_definition {
            actions = [var.action]
            match_attributes {
              protocols = [6]
            }
          }
        }
      }
    }
  }
}
