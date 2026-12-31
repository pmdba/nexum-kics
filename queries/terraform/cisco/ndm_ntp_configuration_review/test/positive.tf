resource "iosxe_ntp" "ios_clock" {
  authenticate = true
  authentication_keys = [
    {
      number = 4
      hmac_sha2_256 = "sensitive-key"
    }
  ]
  servers = [
    {
      ip_address = "192.0.2.10"
      key = 4
    }
  ]
  peers = []
}

resource "nxos_ntp" "nx_clock" {
  authentication_state = "enabled"
  servers = {
    "192.0.2.20" = {
      type   = "server"
      key_id = 7
    }
  }
}
