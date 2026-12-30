resource "aws_lb_listener" "unrelated" {
  mutual_authentication {
    mode = "verify"
  }
}
resource "aws_lb_trust_store" "unrelated" {
  name = "example"
}
