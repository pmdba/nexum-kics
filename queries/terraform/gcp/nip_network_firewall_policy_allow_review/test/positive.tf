resource "google_compute_network_firewall_policy_rule" "allow_ingress" {
  action          = "allow"
  direction       = "INGRESS"
  disabled        = false
  firewall_policy = "projects/example/global/firewallPolicies/policy"
  priority        = 1000
  rule_name       = "allow-ingress"
}

resource "google_compute_network_firewall_policy_rule" "allow_default_enabled" {
  action          = "allow"
  direction       = "EGRESS"
  firewall_policy = "projects/example/global/firewallPolicies/policy"
  priority        = 2000
  rule_name       = "allow-egress"
}
