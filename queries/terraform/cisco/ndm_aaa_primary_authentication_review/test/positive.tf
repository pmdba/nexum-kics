resource "iosxe_aaa_authentication" "remote_primary" {
  logins = [
    {
      name     = "default"
      a1_group = "ADMIN-AUTH"
      a2_local = true
    },
    {
      name     = "management"
      a1_group = "MGMT-AUTH"
      a1_local = false
    },
  ]
}

resource "random_pet" "unrelated" {
  length = 2
}
