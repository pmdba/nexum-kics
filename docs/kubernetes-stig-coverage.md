# Kubernetes STIG V2R6 source and coverage

Assessment started: 2026-12-31.

## Authoritative source

The primary source is the Cyber Exchange catalog's official archive:
[U_Kubernetes_V2R6_STIG.zip](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Kubernetes_V2R6_STIG.zip),
retrieved 2026-12-31. The archive SHA-256 is
`2e66cc46e19889f337b40a7827745146c40c7b532529c03d826ba7462419876a`.
Its embedded `U_Kubernetes_STIG_V2R6_Manual-xccdf.xml` SHA-256 is
`0ca995078bd987a153f5a3238d0812b331883809d11547882bf0cedf0b110e50`.
The benchmark is `Kubernetes_STIG`, version 2, status `accepted` dated
2026-02-12; the release label is Release 6, Benchmark Date 01 Apr 2026.
All 92 rules were read from that embedded XCCDF. The source inventory records
each control/rule ID, rule version, severity, title, complete description,
check, fix, and the XCCDF rule XPath. The one title containing malformed
nonbreaking-space characters is preserved as present in the official XML; the
shared inventory uses its normalized readable spelling.

See [the full source inventory](kubernetes-stig-inventory.csv),
[the per-control representation matrix](kubernetes-stig-mapping.csv), and
the [source manifest](source-manifest.json). The earlier public mirror was
not used as the authority after the official archive was obtained.

## Toolchain and verified representations

The scanner is the repository's pinned
`checkmarx/kics@sha256:8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816`.
Image inspection verified Linux/AMD64 and the executable reported KICS
v2.2.3. KICS' versioned query guide documents Rego's `input.document`,
query metadata and fixture format; its parser guide documents the universal
JSON input model.

The current stable Terraform provider assessed on 2026-12-31 is
`hashicorp/kubernetes` 3.6.0. Its versioned
[manifest schema](https://github.com/hashicorp/terraform-provider-kubernetes/blob/v3.6.0/docs/resources/manifest.md)
accepts a required `manifest` of dynamic type; the post-apply `object`
contains API-returned state/defaults, which KICS does not observe. The
versioned [Pod schema](https://github.com/hashicorp/terraform-provider-kubernetes/blob/v3.6.0/docs/resources/pod.md)
defines `metadata`, `spec`, container `port`, and environment blocks.
Registry search identified 3.6.0 as latest, published 2026-11-27.

The current stable Ansible collection assessed on 2026-12-31 is
`kubernetes.core` 6.6.0. Its
[module documentation](https://docs.ansible.com/projects/ansible/latest/collections/kubernetes/core/k8s_module.html)
and [tagged module source](https://github.com/ansible-collections/kubernetes.core/blob/6.6.0/plugins/modules/k8s.py)
specify `resource_definition` with aliases `definition` and `inline`; it
accepts inline YAML strings, lists, or dictionaries. `state` defaults to
`present`. `src` reads external files, while `template` supports templated
content. Those external/template contents are not treated as inline parsed
objects by the tested KICS input.

The pinned KICS parser was exercised separately for Terraform and Ansible.
Terraform `kubernetes_pod` input is represented under
`document[].resource.kubernetes_pod[name]`; `kubernetes_manifest` input is
under `document[].resource.kubernetes_manifest[name].manifest`. KICS retained
camelCase keys in the generic manifest and normalized typed-provider fields
to snake_case. The Ansible `kubernetes.core.k8s` task was represented under
`document[].playbooks[].tasks[]["kubernetes.core.k8s"].definition`; inline
object content and nested keys were retained. No infrastructure was applied
or executed.

KICS' bundled Terraform query `Secrets As Environment Variables`
(`6d8f1a10-b6cd-48f0-b960-f7c535d5cdb8`) was run against the exact image and
inspected with its Terraform library. It reports typed `kubernetes_pod`
Secret references, but did not report the tested generic
`kubernetes_manifest` camelCase declaration and also emitted an `env_from`
result for a typed Pod containing only a `secret_key_ref`. Those semantics do
not match the verified representation set closely enough to reuse. The
custom V-242415 Terraform query covers the tested typed Pod and generic
manifest forms and distinguishes unknown declarations. The bundled RBAC
query (`826abb30-3cd5-4e0b-a93b-67729b4f7e63`) is not reused as a compliance
assertion because bindings and need-to-know approval are not in its predicate.
`Using Default Namespace` (`abcb818b-5af7-4d72-aba9-6dd84956b451`) does not
cover the V-242383 namespace list and source scope. KICS `-q` selects the
specified tree; custom and bundled scans are therefore executed separately.

## Per-control assessment

The authoritative XCCDF enumerates 92 distinct controls. Initial source review
classified six as partially checkable and 86 as manual/runtime; none is
classified as fully statically checkable or out of scope. The classification
is about whether a limited declaration can be observed, not whether the
requirement is satisfied.

| Control | Source-backed static portion | Terraform representation | Ansible representation | Limits |
|---|---|---|---|---|
| V-242383 | Resource kind and declared namespace | `kubernetes_manifest.manifest`; typed `kubernetes_pod.metadata.namespace` | `kubernetes.core.k8s` inline `resource_definition`/`definition` | Does not establish user ownership or live cluster contents; missing namespace is unknown. |
| V-242414 | Literal `hostPort` values below 1024 | `kubernetes_manifest`; typed Pod `spec.container.port.host_port` | Inline Pod/workload object through `kubernetes.core.k8s` | Finding is review-only; user-Pod applicability, scheduling and runtime binding are unknown. |
| V-242415 | Secret references in container environment declarations | Reuse bundled KICS query `6d8f1a10-b6cd-48f0-b960-f7c535d5cdb8` | Inline Pod/workload object through `kubernetes.core.k8s` | External `src`/template data, arbitrary sensitive literals, and effective runtime environment are not inspected. |
| V-242417 | Pod declarations in the three source-listed system namespaces | `kubernetes_manifest` Pod; typed `kubernetes_pod` | Inline Pod through `kubernetes.core.k8s` | Does not infer whether a Pod is user or management functionality. |
| V-242437 | Declared legacy `PodSecurityPolicy` fields | `kubernetes_manifest` only | Inline `PodSecurityPolicy` through `kubernetes.core.k8s` | Cluster version, API availability, bindings and effective admission are unknown; absence is not reported. |
| V-274884 | Role rules granting read verbs to Secrets | `kubernetes_role`, `kubernetes_cluster_role`, or `kubernetes_manifest` | Inline Role/ClusterRole through `kubernetes.core.k8s` | Does not establish bindings, effective access, documented need, or approval. |

These are informational review signals, not compliance results. Terraform
query IDs end in `000001`; corresponding Ansible IDs end in `000002`. The
mapping CSV records each query ID, verified schema/module, predicate, unknown
handling, fixture plan, and unobservable evidence for each control.

The six partial mappings now have isolated positive/negative/unknown fixtures
and exact KICS IDs, messages, search keys, and line attribution:

| Control | Terraform query | Ansible query |
|---|---|---|
| V-242383 | `6a292383-2b9c-4810-8d70-242383000001` | `6a292383-2b9c-4810-8d70-242383000002` |
| V-242414 | `6a292414-2b9c-4810-8d70-242414000001` | `6a292414-2b9c-4810-8d70-242414000002` |
| V-242415 | `6a292415-2b9c-4810-8d70-242415000001` | `6a292415-2b9c-4810-8d70-242415000002` |
| V-242417 | `6a292417-2b9c-4810-8d70-242417000001` | `6a292417-2b9c-4810-8d70-242417000002` |
| V-242437 | `6a292437-2b9c-4810-8d70-242437000001` | `6a292437-2b9c-4810-8d70-242437000002` |
| V-274884 | `6a274884-2b9c-4810-8d70-274884000001` | `6a274884-2b9c-4810-8d70-274884000002` |

Tested Terraform shapes include generic manifest Pods/workloads and the typed
`kubernetes_pod` schema. Typed provider Deployment/DaemonSet/StatefulSet/Job/
CronJob/ReplicaSet resources have not been independently parser-probed or
implemented. The Ansible query accepts the observed `kubernetes.core.k8s` and
`k8s` task keys and inline `definition`/`resource_definition` object/list
forms; external `src` and template contents are not inlined by the tested
parser. For V-242383, only the query's explicit namespaced-kind allowlist is
selected; a missing namespace is reported unknown and does not imply user
ownership. For V-242417, unknown namespace does not select a system-namespace
Pod, because applicability cannot be safely chosen from that value.

The V-242414 predicate surfaces only declared low numeric host ports or
explicit unresolved/dynamic port values; it does not determine user-Pod scope,
scheduling, or runtime port binding. V-242415 signals explicit Secret
references in `env`/`envFrom`, unresolved named references, and supported
dynamic environment declarations; arbitrary sensitive literals and effective
runtime values remain out of scope. The V-242437 signal reports legacy PSP
field declarations (including missing/null/expression values as unknown) but
does not establish that the API exists or is enforced. V-274884 reports
declared Secret read grants or identifiable unresolved rules; it cannot
resolve RoleBindings, effective permissions, documented need, or approval.

Additional provider representations such as typed Deployment, StatefulSet,
DaemonSet, Job, and CronJob resources are not claimed covered unless listed
and tested in the mapping. A generic manifest's ability to accept arbitrary
objects does not mean Terraform's typed resources, external Ansible source
files, Helm charts, templates, or provider-managed control-plane settings are
parsed equivalently.

## Test and execution status

The inventory validator optionally reconciles the complete inventory to the
official archive using `python tests/test_kubernetes_stig_inventory.py
--official-archive <zip>`. This was run successfully against the retrieved
archive: all 92 rule versions, titles, full VulnDiscussion requirements,
check content, and fixes matched. `python tests/test_kubernetes_stig.py`
passed all 12 isolated custom queries. The full custom trees also passed:
Terraform 340 parsed files / 48 queries and Ansible 211 parsed files / 46
queries, with zero parse failures and zero query-execution failures. Their
findings remain informational and do not fail the evaluation gate. Metadata
IDs are checked for collisions within the repository and the bundled KICS
metadata by the isolated test. That test also reruns the bundled Secret query,
asserting its exact two results, IDs, file/line attribution, and zero parse or
query failures.

Reproduce the full custom-tree validation with
`python tests/test_custom_query_tree.py`; CI publishes each platform's JSON
report. Each scanner invocation uses the pinned image and `--ignore-on-exit
results`, so the report counters and produced report are asserted in addition
to the process exit code. The bundled scan remains separate and is not merged
into custom results.

**Coverage is incomplete.** Official enumeration and source text verification
are complete. Six controls have tested partial review signals; 86 controls
remain manual/runtime in this inventory. Provider-typed workload resources
other than `kubernetes_pod`, cloud-managed-cluster resources, and host-level
Ansible candidate modules have not all been schema- and parser-assessed.
Terraform generic-manifest expressions that KICS omits from parsed input,
Ansible external files/templates, task execution, live state, effective
authorization, system/user workload role, and organizational approval remain
unobservable or explicit coverage gaps. No finding or absence of findings
establishes compliance.
