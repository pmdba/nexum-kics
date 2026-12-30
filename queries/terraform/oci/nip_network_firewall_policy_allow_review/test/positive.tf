resource "oci_network_firewall_network_firewall_policy_security_rule" "allow_ssh" {
  action                    = "ALLOW"
  name                      = "allow-ssh"
  network_firewall_policy_id = "ocid1.networkfirewallpolicy.example"
  condition {
    source_address = ["trusted"]
  }
}

resource "oci_network_firewall_network_firewall_policy_security_rule" "allow_https" {
  action                    = "ALLOW"
  name                      = "allow-https"
  network_firewall_policy_id = "ocid1.networkfirewallpolicy.example"
  condition {
    destination_address = ["public"]
  }
}
