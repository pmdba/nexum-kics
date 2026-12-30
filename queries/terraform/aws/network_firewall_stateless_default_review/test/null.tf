resource "aws_networkfirewall_firewall_policy" "null" {
  name = "null"
  firewall_policy {
    stateless_default_actions          = null
    stateless_fragment_default_actions = ["aws:drop"]
  }
}
