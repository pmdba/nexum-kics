resource "aws_inspector2_enabler" "all_types" {
  account_ids = ["123456789012"]
  resource_types = ["EC2", "ECR", "LAMBDA", "LAMBDA_CODE", "CODE_REPOSITORY"]
}
