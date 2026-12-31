resource "kubernetes_manifest" "system_pod" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "system-pod", namespace = "kube-system" }
  }
}

resource "kubernetes_pod" "public_pod" {
  metadata {
    name      = "public-pod"
    namespace = "kube-public"
  }
  spec {
    container {
      name  = "app"
      image = "example.invalid/app"
    }
  }
}
