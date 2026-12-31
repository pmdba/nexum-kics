resource "oci_network_firewall_network_firewall_policy_security_rule" "drop" {
  action = "DROP"
  name = "drop"
  network_firewall_policy_id = "policy"
  condition {}
}

resource "oci_network_firewall_network_firewall_policy_security_rule" "allow" {
  action = "ALLOW"
  name = "allow"
  network_firewall_policy_id = "policy"
  condition {}
}

resource "oci_network_firewall_network_firewall_policy" "unrelated" {
  compartment_id = "compartment"
}

resource "oci_network_firewall_network_firewall_policy_security_rule" "reject" {
  action = "REJECT"
  name = "reject"
  network_firewall_policy_id = "policy"
  condition {}
}
