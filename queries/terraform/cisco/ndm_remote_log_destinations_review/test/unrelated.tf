resource "aws_instance" "not_a_network_device_log_destination" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
}
