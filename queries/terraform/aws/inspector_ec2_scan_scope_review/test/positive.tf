resource "aws_inspector2_enabler" "ecr_only" {
  account_ids = ["123456789012"]
  resource_types = ["ECR"]
}
