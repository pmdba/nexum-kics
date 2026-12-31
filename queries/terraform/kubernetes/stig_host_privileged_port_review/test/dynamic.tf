resource "kubernetes_pod" "dynamic_port" {
  metadata {
    name      = "dynamic-port"
    namespace = "default"
  }
  spec {
    container {
      name  = "app"
      image = "example.invalid/app"
      dynamic "port" {
        for_each = var.ports
        content {
          container_port = port.value.container_port
          host_port      = port.value.host_port
        }
      }
    }
  }
}
