resource "kubernetes_manifest" "incomplete_policy" {
  manifest = {
    apiVersion = "policy/v1beta1"
    kind       = "PodSecurityPolicy"
    metadata   = { name = "incomplete-policy" }
    spec       = { runAsUser = var.run_as_user, supplementalGroups = null }
  }
}
