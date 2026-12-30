variable "priorities" {
  type = list(number)
}

resource "aws_networkfirewall_rule_group" "dynamic" {
  capacity = 100
  name     = "dynamic"
  type     = "STATELESS"
  rule_group {
    rules_source {
      stateless_rules_and_custom_actions {
        dynamic "stateless_rule" {
          for_each = var.priorities
          content {
            priority = stateless_rule.value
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
}
