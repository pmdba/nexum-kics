resource "kubernetes_role" "secret_reader" {
  metadata {
    name      = "secret-reader"
    namespace = "application"
  }
  rule {
    api_groups = [""]
    resources  = ["secrets"]
    verbs      = ["get", "list"]
  }
}

resource "kubernetes_manifest" "wildcard_reader" {
  manifest = {
    apiVersion = "rbac.authorization.k8s.io/v1"
    kind       = "ClusterRole"
    metadata   = { name = "wildcard-reader" }
    rules      = [{ apiGroups = ["*"], resources = ["*"], verbs = ["*"] }]
  }
}

resource "kubernetes_manifest" "secret_environment" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "secret-environment", namespace = "application" }
    spec       = {
      containers = [{
        name  = "app"
        image = "example.invalid/app"
        env   = [{ name = "PASSWORD", valueFrom = { secretKeyRef = { name = "app-secret", key = "password" } } }]
      }]
    }
  }
}

resource "kubernetes_pod" "typed_secret_environment" {
  metadata {
    name      = "typed-secret-environment"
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
