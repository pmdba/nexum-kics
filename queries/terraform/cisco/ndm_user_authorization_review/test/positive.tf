resource "iosxe_username" "operator" {
  name      = "operator"
  privilege = 7
}

resource "iosxe_username" "administrator" {
  name      = "administrator"
  privilege = 15
}
