variable "rule_type" {
  type = string
}

resource "aws_networkfirewall_rule_group" "unknown_type_literal" {
  capacity = 100
  name     = "unknown-type-literal"
  type     = var.rule_type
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
