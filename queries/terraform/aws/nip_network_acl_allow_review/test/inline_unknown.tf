resource "aws_network_acl" "unknown_actions" {
  vpc_id = "vpc-example"
  ingress {
    rule_no = 100
    action = var.action
    protocol = "tcp"
    from_port = 80
    to_port = 80
    cidr_block = "10.0.0.0/8"
  }
  ingress {
    rule_no = 110
    action = null
    protocol = "tcp"
    from_port = 80
    to_port = 80
    cidr_block = "10.0.0.0/8"
  }
  egress {
    rule_no = 100
    protocol = "tcp"
    from_port = 80
    to_port = 80
    cidr_block = "10.0.0.0/8"
  }
}

resource "aws_network_acl" "unknown_collection" {
  vpc_id = "vpc-example"
  ingress = var.ingress_rules
  egress = null
}

resource "aws_network_acl" "unknown_item" {
  vpc_id = "vpc-example"
  egress = [var.rule]
}
