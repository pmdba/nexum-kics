resource "iosxe_snmp_server" "sha_user" {
  users = [{
    username          = "audit-reader"
    v3_auth_algorithm = "sha"
    v3_auth_sha2      = "256"
    auth_password     = "fixture-secret-not-reported"
  }]
}

resource "nxos_snmp" "sha2_user" {
  local_users = {
    audit_reader = {
      authentication_type = "sha-256"
      password             = "fixture-secret-not-reported"
    }
    observer = {
      authentication_type = "md5"
    }
  }
}

resource "random_pet" "unrelated" {
  length = 2
}
