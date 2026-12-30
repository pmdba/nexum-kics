variable "extra_policies" {
  type = list(string)
}

resource "aws_networkfirewall_firewall_policy" "dynamic_mixed" {
  name = "dynamic-mixed"
  firewall_policy {
    stateless_default_actions          = ["aws:forward_to_sfe"]
    stateless_fragment_default_actions = ["aws:drop"]
  }
  dynamic "firewall_policy" {
    for_each = var.extra_policies
    content {
      stateless_default_actions          = [firewall_policy.value]
      stateless_fragment_default_actions = ["aws:drop"]
    }
  }
}
