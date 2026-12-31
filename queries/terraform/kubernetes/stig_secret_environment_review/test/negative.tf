resource "kubernetes_manifest" "ordinary_environment" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "ordinary-pod", namespace = "application" }
    spec       = {
      containers = [{
        name  = "app"
        image = "example.invalid/app"
        env   = [{ name = "LOG_LEVEL", value = "info" }]
      }]
    }
  }
}

resource "kubernetes_manifest" "unrelated_service" {
  manifest = {
    apiVersion = "v1"
    kind       = "Service"
    metadata   = { name = "unrelated-service", namespace = "application" }
  }
}
