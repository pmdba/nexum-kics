resource "google_compute_network_firewall_policy_rule" "dynamic_action" {
  action          = each.value.action
  direction       = "INGRESS"
  firewall_policy = "projects/example/global/firewallPolicies/policy"
  priority        = each.value.priority
  rule_name       = "dynamic-action"
  for_each        = var.policy_rules
}
