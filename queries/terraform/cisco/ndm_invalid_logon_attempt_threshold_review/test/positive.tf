resource "iosxe_aaa" "three_attempt_threshold" {
  local_authentication_max_fail_attempts = 3
}

resource "iosxe_aaa" "other_threshold" {
  local_authentication_max_fail_attempts = 5
}

resource "random_pet" "unrelated" {
  length = 2
}
