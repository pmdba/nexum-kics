resource "kubernetes_manifest" "non_privileged_port" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "safe-port", namespace = "default" }
    spec       = { containers = [{ name = "app", image = "example.invalid/app", ports = [{ containerPort = 8080, hostPort = 1024 }] }] }
  }
}

resource "kubernetes_manifest" "system_namespace" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "system-port", namespace = "kube-system" }
    spec       = { containers = [{ name = "app", image = "example.invalid/app", ports = [{ containerPort = 80, hostPort = 80 }] }] }
  }
}
