variable "actions" {
  type = list(string)
}

resource "aws_networkfirewall_rule_group" "unknown_list" {
  capacity = 100
  name     = "unknown-list"
  type     = "STATELESS"
  rule_group {
    rules_source {
      stateless_rules_and_custom_actions {
        stateless_rule {
          priority = 1
          rule_definition {
            actions = var.actions
            match_attributes {
              protocols = [6]
            }
          }
        }
      }
    }
  }
}
