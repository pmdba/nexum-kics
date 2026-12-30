resource "aws_networkfirewall_rule_group" "conflict" {
  capacity = 100
  name     = "conflict"
  type     = "STATELESS"
  rule_group {
    rules_source {
      stateless_rules_and_custom_actions {
        stateless_rule {
          priority = 1
          rule_definition {
            actions = ["aws:pass", "aws:drop"]
            match_attributes {
              protocols = [6]
            }
          }
        }
      }
    }
  }
}
