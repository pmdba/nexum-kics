resource "kubernetes_manifest" "unknown_reader" {
  manifest = {
    apiVersion = "rbac.authorization.k8s.io/v1"
    kind       = "Role"
    metadata   = { name = "unknown-reader", namespace = "application" }
    rules      = var.rules
  }
}

resource "kubernetes_manifest" "null_verbs" {
  manifest = {
    apiVersion = "rbac.authorization.k8s.io/v1"
    kind       = "Role"
    metadata   = { name = "null-verbs", namespace = "application" }
    rules      = [{ apiGroups = [""], resources = ["secrets"], verbs = null }]
  }
}

resource "kubernetes_cluster_role" "dynamic_rules" {
  metadata {
    name = "dynamic-rules"
  }
  dynamic "rule" {
    for_each = var.rules
    content {
      api_groups = [""]
      resources  = ["secrets"]
      verbs      = rule.value.verbs
    }
  }
}
