resource "google_compute_network_firewall_policy_rule" "denied" {
  action          = "deny"
  direction       = "INGRESS"
  firewall_policy = "projects/example/global/firewallPolicies/policy"
  priority        = 100
  rule_name       = "deny"
}

resource "google_compute_network_firewall_policy_rule" "disabled_allow" {
  action          = "allow"
  direction       = "INGRESS"
  disabled        = true
  firewall_policy = "projects/example/global/firewallPolicies/policy"
  priority        = 200
  rule_name       = "disabled"
}

resource "google_compute_firewall" "unrelated" {
  name    = "unrelated"
  network = "default"
}
