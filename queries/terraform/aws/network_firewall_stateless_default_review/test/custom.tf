resource "aws_networkfirewall_firewall_policy" "custom" {
  name = "custom"
  firewall_policy {
    stateless_default_actions          = ["aws:forward_to_sfe", "example_metric"]
    stateless_fragment_default_actions = ["aws:drop"]
    stateless_custom_action {
      action_name = "example_metric"
      action_definition {
        publish_metric_action {
          dimension {
            value = "example"
          }
        }
      }
    }
  }
}
