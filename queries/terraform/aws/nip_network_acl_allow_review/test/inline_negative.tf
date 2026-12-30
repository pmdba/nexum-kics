resource "aws_network_acl" "deny" {
  vpc_id = "vpc-example"
  ingress {
    rule_no = 100
    action = "deny"
    protocol = "tcp"
    from_port = 22
    to_port = 22
    cidr_block = "10.0.0.0/8"
  }
  egress = []
}

resource "aws_network_acl" "unspecified" {
  vpc_id = "vpc-example"
}

resource "aws_security_group" "unrelated" {
  name = "example"
}
