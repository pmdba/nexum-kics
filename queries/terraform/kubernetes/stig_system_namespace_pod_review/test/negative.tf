resource "kubernetes_manifest" "application_pod" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "app-pod", namespace = "application" }
  }
}
