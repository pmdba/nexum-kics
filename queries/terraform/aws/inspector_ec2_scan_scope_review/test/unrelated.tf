resource "aws_inspector2_organization_configuration" "unrelated" {
  auto_enable {
    ec2 = false
    ecr = false
  }
}
