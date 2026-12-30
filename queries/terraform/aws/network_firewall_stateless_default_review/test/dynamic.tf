variable "policies" {
  type = list(string)
}

resource "aws_networkfirewall_firewall_policy" "dynamic" {
  name = "dynamic"
  dynamic "firewall_policy" {
    for_each = var.policies
    content {
      stateless_default_actions          = [firewall_policy.value]
      stateless_fragment_default_actions = ["aws:drop"]
    }
  }
}
