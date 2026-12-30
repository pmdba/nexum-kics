variable "priorities" {
  type = list(number)
}

resource "aws_networkfirewall_rule_group" "dynamic_mixed" {
  capacity = 100
  name     = "dynamic-mixed"
  type     = "STATELESS"
  rule_group {
    rules_source {
      stateless_rules_and_custom_actions {
        stateless_rule {
          priority = 1
          rule_definition {
            actions = ["aws:forward_to_sfe"]
            match_attributes {
              protocols = [6]
            }
          }
        }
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
