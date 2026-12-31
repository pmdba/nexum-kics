resource "oci_network_firewall_network_firewall_policy_security_rule" "detect" {
  action = "INSPECT"
  inspection = "INTRUSION_DETECTION"
  name = "detect"
  network_firewall_policy_id = "policy"
  condition {}
}

resource "oci_network_firewall_network_firewall_policy_security_rule" "prevent" {
  action = "INSPECT"
  inspection = "INTRUSION_PREVENTION"
  name = "prevent"
  network_firewall_policy_id = "policy"
  condition {}
}
