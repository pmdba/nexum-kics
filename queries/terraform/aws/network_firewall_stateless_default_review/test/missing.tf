resource "aws_networkfirewall_firewall_policy" "missing" {
  name = "missing"
  firewall_policy {
    stateless_fragment_default_actions = ["aws:drop"]
  }
}
