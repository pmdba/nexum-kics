resource "aws_networkfirewall_firewall_policy" "conflict" {
  name = "conflict"
  firewall_policy {
    stateless_default_actions          = ["aws:pass", "aws:drop"]
    stateless_fragment_default_actions = ["aws:forward_to_sfe"]
  }
}
