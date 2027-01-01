resource "kubernetes_manifest" "secret_environment" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "manifest-pod", namespace = "application" }
    spec       = {
      containers = [{
        name  = "app"
        image = "example.invalid/app"
        env   = [{ name = "PASSWORD", valueFrom = { secretKeyRef = { name = "app-secret", key = "password" } } }]
        envFrom = [{ secretRef = { name = "shared-secret" } }]
      }]
    }
  }
}

resource "kubernetes_pod" "typed_secret_environment" {
  metadata {
    name      = "typed-pod"
    namespace = "application"
  }
  spec {
    container {
      name  = "app"
      image = "example.invalid/app"
      env {
        name = "PASSWORD"
        value_from {
          secret_key_ref {
            name = "app-secret"
            key  = "password"
          }
        }
      }
    }
  }
}
