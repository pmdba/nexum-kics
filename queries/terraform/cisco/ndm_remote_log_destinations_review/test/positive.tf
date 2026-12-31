resource "iosxe_logging" "ios_logs" {
  ipv4_hosts = [
    { ipv4_host = "192.0.2.40" },
    { ipv4_host = "192.0.2.41" },
  ]
  ipv6_vrf_hosts = [
    { ipv6_host = "2001:db8::40", vrf = "management" },
  ]
}

resource "nxos_logging" "nx_logs" {
  remote_destinations = {
    "192.0.2.50" = {
      admin_state = "disabled"
      transport   = "tls"
    }
  }
}
