resource "aws_inspector2_enabler" "first" {
  account_ids = ["123456789012"]
  resource_types = ["LAMBDA"]
}

resource "aws_inspector2_enabler" "second" {
  account_ids = ["123456789012"]
  resource_types = ["CODE_REPOSITORY"]
}
