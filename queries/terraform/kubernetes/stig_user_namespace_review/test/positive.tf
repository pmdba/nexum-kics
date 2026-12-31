resource "kubernetes_manifest" "default_pod" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "user-pod", namespace = "default" }
  }
}

resource "kubernetes_pod" "kube_public" {
  metadata {
    name      = "other-pod"
    namespace = "kube-public"
  }
  spec {
    container {
      name  = "app"
      image = "example.invalid/app"
    }
  }
}
