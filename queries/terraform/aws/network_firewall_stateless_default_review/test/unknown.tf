variable "action" {
  type = string
}

resource "aws_networkfirewall_firewall_policy" "unknown" {
  name = "unknown"
  firewall_policy {
    stateless_default_actions          = ["aws:forward_to_sfe", var.action]
    stateless_fragment_default_actions = ["aws:drop"]
  }
}
