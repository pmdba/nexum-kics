resource "kubernetes_manifest" "legacy_policy" {
  manifest = {
    apiVersion = "policy/v1beta1"
    kind       = "PodSecurityPolicy"
    metadata   = { name = "legacy-policy" }
    spec = {
      runAsUser         = { rule = "MustRunAsNonRoot" }
      supplementalGroups = { rule = "MustRunAs", ranges = [{ min = 1, max = 100 }] }
      fsGroup            = { rule = "MustRunAs" }
    }
  }
}
