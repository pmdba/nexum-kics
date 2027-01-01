resource "kubernetes_manifest" "null_host_port" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "null-port", namespace = "default" }
    spec       = { containers = [{ name = "app", image = "example.invalid/app", ports = [{ containerPort = 80, hostPort = null }] }] }
  }
}
