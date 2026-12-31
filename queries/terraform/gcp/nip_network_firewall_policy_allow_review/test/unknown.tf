resource "google_compute_network_firewall_policy_rule" "unknown_action" {
  action          = var.action
  direction       = "INGRESS"
  firewall_policy = "projects/example/global/firewallPolicies/policy"
  priority        = 100
  rule_name       = "unknown-action"
}

resource "google_compute_network_firewall_policy_rule" "unknown_disabled" {
  action          = "allow"
  direction       = "INGRESS"
  disabled        = var.disabled
  firewall_policy = "projects/example/global/firewallPolicies/policy"
  priority        = 200
  rule_name       = "unknown-disabled"
}
