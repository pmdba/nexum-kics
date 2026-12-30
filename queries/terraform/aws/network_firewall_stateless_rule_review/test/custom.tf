resource "aws_networkfirewall_rule_group" "custom" {
  capacity = 100
  name     = "custom"
  type     = "STATELESS"
  rule_group {
    rules_source {
      stateless_rules_and_custom_actions {
        custom_action {
          action_name = "example_metric"
          action_definition {
            publish_metric_action {
              dimension {
                value = "example"
              }
            }
          }
        }
        stateless_rule {
          priority = 1
          rule_definition {
            actions = ["aws:pass", "example_metric"]
            match_attributes {
              protocols = [6]
            }
          }
        }
      }
    }
  }
}
