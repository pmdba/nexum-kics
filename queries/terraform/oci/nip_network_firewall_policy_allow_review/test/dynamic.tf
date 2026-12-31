resource "oci_network_firewall_network_firewall_policy_security_rule" "dynamic_action" {
  for_each                  = var.rules
  action                    = each.value.action
  name                      = each.key
  network_firewall_policy_id = "ocid1.networkfirewallpolicy.example"
  condition {
    source_address = ["trusted"]
  }
}
