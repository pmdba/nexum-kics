resource "aws_instance" "not_a_network_device_ntp_resource" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
}
