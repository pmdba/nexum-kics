variable "definitions" {
  type = list(string)
}

resource "aws_networkfirewall_rule_group" "dynamic_definition" {
  capacity = 100
  name     = "dynamic-definition"
  type     = "STATELESS"
  rule_group {
    rules_source {
      stateless_rules_and_custom_actions {
        stateless_rule {
          priority = 1
          dynamic "rule_definition" {
            for_each = var.definitions
            content {
              actions = [rule_definition.value]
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
