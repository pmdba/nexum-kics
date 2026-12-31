resource "kubernetes_manifest" "unknown_port" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "unknown-port", namespace = "default" }
    spec       = { containers = [{ name = "app", image = "example.invalid/app", ports = [{ containerPort = 80, hostPort = var.host_port }] }] }
  }
}
