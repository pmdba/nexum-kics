resource "kubernetes_manifest" "missing_namespace" {
  manifest = {
    apiVersion = "v1"
    kind       = "ConfigMap"
    metadata   = { name = "missing-namespace" }
  }
}

resource "kubernetes_manifest" "null_namespace" {
  manifest = {
    apiVersion = "v1"
    kind       = "Secret"
    metadata   = { name = "null-namespace", namespace = null }
  }
}
