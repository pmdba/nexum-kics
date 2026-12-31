resource "aws_network_acl" "inline" {
  vpc_id = "vpc-example"

  ingress {
    rule_no    = 100
    action     = "allow"
    protocol   = "tcp"
    from_port  = 80
    to_port    = 80
    cidr_block = "10.0.0.0/8"
  }

  ingress {
    rule_no    = 110
    action     = "deny"
    protocol   = "tcp"
    from_port  = 22
    to_port    = 22
    cidr_block = "10.0.0.0/8"
  }

  egress {
    rule_no    = 100
    action     = "allow"
    protocol   = "-1"
    from_port  = 0
    to_port    = 0
    cidr_block = "0.0.0.0/0"
  }
}

resource "aws_network_acl" "attribute_rules" {
  vpc_id = "vpc-example"
  ingress = [
    { rule_no = 200, action = "allow", protocol = "udp", from_port = 53, to_port = 53, cidr_block = "10.0.0.0/8" }
  ]
}
