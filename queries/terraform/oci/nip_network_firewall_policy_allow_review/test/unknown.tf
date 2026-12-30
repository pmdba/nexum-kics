resource "oci_network_firewall_network_firewall_policy_security_rule" "missing_action" {
  name                      = "missing-action"
  network_firewall_policy_id = "ocid1.networkfirewallpolicy.example"
  condition {
    source_address = ["trusted"]
  }
}

resource "oci_network_firewall_network_firewall_policy_security_rule" "null_action" {
  action                    = null
  name                      = "null-action"
  network_firewall_policy_id = "ocid1.networkfirewallpolicy.example"
  condition {
    source_address = ["trusted"]
  }
}

resource "oci_network_firewall_network_firewall_policy_security_rule" "unknown_action" {
  action                    = var.action
  name                      = "unknown-action"
  network_firewall_policy_id = "ocid1.networkfirewallpolicy.example"
  condition {
    source_address = ["trusted"]
  }
}
