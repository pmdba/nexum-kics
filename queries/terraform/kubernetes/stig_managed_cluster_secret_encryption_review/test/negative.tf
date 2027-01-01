resource "aws_eks_node_group" "unrelated" {
  cluster_name    = "not-selected"
  node_group_name = "workers"
}
