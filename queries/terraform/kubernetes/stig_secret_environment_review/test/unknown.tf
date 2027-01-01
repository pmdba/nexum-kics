resource "kubernetes_manifest" "templated_secret_environment" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "unknown-secret-pod", namespace = "application" }
    spec       = {
      containers = [{
        name  = "app"
        image = "example.invalid/app"
        env   = [{ name = "PASSWORD", valueFrom = { secretKeyRef = { name = var.secret_name, key = "password" } } }]
      }]
    }
  }
}

resource "kubernetes_pod" "dynamic_environment" {
  metadata {
    name      = "dynamic-env-pod"
    namespace = "application"
  }
  spec {
    container {
      name  = "app"
      image = "example.invalid/app"
      dynamic "env" {
        for_each = var.environment
        content {
          name  = env.value.name
          value = env.value.value
        }
      }

      resource "kubernetes_manifest" "unresolved_environment" {
        manifest = {
          apiVersion = "v1"
          kind       = "Pod"
          metadata   = { name = "unresolved-env-pod", namespace = "application" }
          spec       = {
            containers = [{
              name  = "app"
              image = "example.invalid/app"
              env   = var.environment
            }]
          }
        }
      }

      resource "kubernetes_manifest" "unresolved_value_from" {
        manifest = {
          apiVersion = "v1"
          kind       = "Pod"
          metadata   = { name = "unresolved-ref-pod", namespace = "application" }
          spec       = {
            containers = [{
              name  = "app"
              image = "example.invalid/app"
              env   = [{ name = "PASSWORD", valueFrom = var.secret_reference }]
            }]
          }
        }
      }
    }
  }
}
