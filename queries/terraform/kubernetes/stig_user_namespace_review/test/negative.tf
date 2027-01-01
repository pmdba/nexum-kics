resource "kubernetes_manifest" "app_namespace" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "app-pod", namespace = "application" }
  }
}
