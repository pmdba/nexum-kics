resource "oci_network_firewall_network_firewall_policy_security_rule" "dynamic" {
  for_each = var.rules
  action = each.value.action
  inspection = each.value.inspection
  name = each.key
  network_firewall_policy_id = "policy"
  condition {}
}
