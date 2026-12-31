resource "oci_network_firewall_network_firewall_policy_security_rule" "drop" {
  action                    = "DROP"
  name                      = "drop"
  network_firewall_policy_id = "ocid1.networkfirewallpolicy.example"
  condition {
    source_address = ["untrusted"]
  }
}

resource "oci_network_firewall_network_firewall_policy_security_rule" "inspect" {
  action                    = "INSPECT"
  inspection                = "INTRUSION_PREVENTION"
  name                      = "inspect"
  network_firewall_policy_id = "ocid1.networkfirewallpolicy.example"
  condition {
    source_address = ["all"]
  }
}

resource "aws_security_group" "unrelated" {
  name = "not-oci-network-firewall"
}
