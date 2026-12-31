resource "aws_instance" "unrelated" {
  ami           = "ami-placeholder"
  instance_type = "t3.micro"
}
