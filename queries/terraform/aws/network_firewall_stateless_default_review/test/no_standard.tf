resource "aws_networkfirewall_firewall_policy" "no_standard" {
  name = "no-standard"
  firewall_policy {
    stateless_default_actions          = ["example_metric"]
    stateless_fragment_default_actions = ["aws:drop"]
  }
}
