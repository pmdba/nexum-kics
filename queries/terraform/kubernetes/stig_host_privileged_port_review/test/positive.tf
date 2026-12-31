resource "kubernetes_manifest" "low_host_port" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "low-port", namespace = "default" }
    spec       = { containers = [{ name = "app", image = "example.invalid/app", ports = [{ containerPort = 80, hostPort = 443 }] }] }
  }
}

resource "kubernetes_pod" "typed_low_port" {
  metadata {
    name      = "typed-low-port"
    namespace = "default"
  }
  spec {
    container {
      name  = "app"
      image = "example.invalid/app"
      port {
        container_port = 80
        host_port      = 80
      }
    }
  }
}
