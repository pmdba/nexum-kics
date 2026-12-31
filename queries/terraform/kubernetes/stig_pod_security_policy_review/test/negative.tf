resource "kubernetes_manifest" "unrelated_kind" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "ordinary-pod" }
  }
}
