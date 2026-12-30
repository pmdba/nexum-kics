resource "aws_inspector2_enabler" "ec2" {
  account_ids = ["123456789012"]
  resource_types = ["EC2", "ECR"]
}
