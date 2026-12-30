resource "oci_network_firewall_network_firewall_policy_security_rule" "unknown_action" {
  action = var.action
  name = "unknown"
  network_firewall_policy_id = "policy"
  condition {}
}

resource "oci_network_firewall_network_firewall_policy_security_rule" "unknown_inspection" {
  action = "INSPECT"
  inspection = var.inspection
  name = "unknown-inspection"
  network_firewall_policy_id = "policy"
  condition {}
}

resource "oci_network_firewall_network_firewall_policy_security_rule" "missing_action" {
  name = "missing"
  network_firewall_policy_id = "policy"
  condition {}
}

resource "oci_network_firewall_network_firewall_policy_security_rule" "null_inspection" {
  action = "INSPECT"
  inspection = null
  name = "null"
  network_firewall_policy_id = "policy"
  condition {}
}

resource "oci_network_firewall_network_firewall_policy_security_rule" "null_action" {
  action = null
  name = "null-action"
  network_firewall_policy_id = "policy"
  condition {}
}

resource "oci_network_firewall_network_firewall_policy_security_rule" "missing_inspection" {
  action = "INSPECT"
  name = "missing-inspection"
  network_firewall_policy_id = "policy"
  condition {}
}
