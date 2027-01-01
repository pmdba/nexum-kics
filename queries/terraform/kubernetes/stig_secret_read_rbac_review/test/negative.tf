resource "kubernetes_manifest" "pod_reader" {
  manifest = {
    apiVersion = "rbac.authorization.k8s.io/v1"
    kind       = "Role"
    metadata   = { name = "pod-reader", namespace = "application" }
    rules      = [{ apiGroups = [""], resources = ["pods"], verbs = ["get"] }]
  }
}
