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

The authoritative XCCDF enumerates 92 distinct controls. Eleven now have a
tested, partial review signal; 81 remain manual/runtime in this inventory.
None is classified as fully statically checkable or out of scope. The
classification is about whether a limited declaration can be observed, not
whether the requirement is satisfied.

| Control | Source-backed static portion | Terraform representation | Ansible representation | Limits |
|---|---|---|---|---|
| V-242383 | Resource kind and declared namespace | `kubernetes_manifest`; typed Pod and six typed workloads, namespace coverage is fixture-limited | Inline `kubernetes.core.k8s`/`k8s` objects; workload cases fixture-limited | Does not establish user ownership or live cluster contents; missing namespace is unknown. |
| V-242414 | Literal `hostPort` values below 1024 | `kubernetes_manifest`; typed Pod, Deployment, DaemonSet, StatefulSet, Job, CronJob, ReplicationController | Inline Pod templates for the same six workload kinds | Finding is review-only; user-Pod applicability, scheduling and runtime binding are unknown. |
| V-242415 | Secret references in container environment declarations | Custom query covers `kubernetes_manifest`, Pod and six typed workloads | Inline Pod templates for six workload kinds | External `src`/template data, arbitrary sensitive literals, and effective runtime environment are not inspected. |
| V-242417 | Pod declarations in the three source-listed system namespaces | `kubernetes_manifest`; typed Pod and tested Job/StatefulSet/CronJob templates | Inline Pod and tested CronJob template; other workload scope is incomplete | Does not infer whether a Pod is user or management functionality. |
| V-242437 | Declared legacy `PodSecurityPolicy` fields | `kubernetes_manifest` only | Inline `PodSecurityPolicy` through `kubernetes.core.k8s` | Cluster version, API availability, bindings and effective admission are unknown; absence is not reported. |
| V-242452 / V-242456 | Review declared mode for exact kubelet config paths | No Kubernetes provider host-file resource verified | Ansible metadata-module tasks for `/etc/kubernetes/kubelet.conf` and `/var/lib/kubelet/config.yaml` | Review only; missing mode/default, host identity, effective permissions, and execution are unknown. |
| V-242453 / V-242457 | Review declared owner/group for the same exact kubelet config paths | No Kubernetes provider host-file resource verified | Ansible metadata-module tasks for the two exact paths | Review only; effective ownership and Kubernetes-node applicability are unknown. |
| V-274882 | Review related managed-cluster secret-encryption declarations | EKS `encryption_config.resources`, GKE `database_encryption.state`, AKS `key_management_service.key_vault_key_id` | No verified cloud-managed-cluster Ansible representation | Does not expose Kubernetes API-server encryption-provider file contents/order or effective encryption. |
| V-274884 | Role rules granting read verbs to Secrets | `kubernetes_role`, `kubernetes_cluster_role`, or `kubernetes_manifest` | Inline Role/ClusterRole through `kubernetes.core.k8s` | Does not establish bindings, effective access, documented need, or approval. |

These are informational review signals, not compliance results. Terraform
query IDs end in `000001`; corresponding Ansible IDs end in `000002`. The
mapping CSV records each query ID, verified schema/module, predicate, unknown
handling, fixture plan, and unobservable evidence for each control.

Each mapping has isolated positive/negative/unknown fixtures and exact KICS
IDs, messages, search keys, and line attribution where the parser supplies it:

| Control | Terraform query | Ansible query |
|---|---|---|
| V-242383 | `6a292383-2b9c-4810-8d70-242383000001` | `6a292383-2b9c-4810-8d70-242383000002` |
| V-242414 | `6a292414-2b9c-4810-8d70-242414000001` | `6a292414-2b9c-4810-8d70-242414000002` |
| V-242415 | `6a292415-2b9c-4810-8d70-242415000001` | `6a292415-2b9c-4810-8d70-242415000002` |
| V-242417 | `6a292417-2b9c-4810-8d70-242417000001` | `6a292417-2b9c-4810-8d70-242417000002` |
| V-242437 | `6a292437-2b9c-4810-8d70-242437000001` | `6a292437-2b9c-4810-8d70-242437000002` |
| V-274884 | `6a274884-2b9c-4810-8d70-274884000001` | `6a274884-2b9c-4810-8d70-274884000002` |
| V-242452 / V-242456 | — | `6a292452-2b9c-4810-8d70-242452000002` |
| V-242453 / V-242457 | — | `6a292453-2b9c-4810-8d70-242453000002` |
| V-274882 | `6a274882-2b9c-4810-8d70-274882000001` | — |

Typed Terraform coverage now also includes
`kubernetes_deployment`, `kubernetes_daemonset`,
`kubernetes_stateful_set`, `kubernetes_job`, `kubernetes_cron_job`, and
`kubernetes_replication_controller`, using provider 3.6.0's versioned
resource documentation and KICS v2.2.3's observed parsed resource/template
paths. Fixtures exercise literal host ports and Secret references across all
six types. Namespace review fixtures exercise default/user namespace cases
for Deployment, Job, StatefulSet, and ReplicationController; system namespace
template cases exercise Job, StatefulSet, and CronJob. Typed
ReplicaSet resources were not verified in this assessment.

The provider also documents version-suffixed resources such as
`kubernetes_pod_v1`, `kubernetes_deployment_v1`,
`kubernetes_daemon_set_v1`, `kubernetes_stateful_set_v1`,
`kubernetes_job_v1`, `kubernetes_cron_job_v1`, and
`kubernetes_replication_controller_v1` (see the provider's
[versioned-resource guide](https://registry.terraform.io/providers/hashicorp/kubernetes/3.6.0/docs/guides/versioned-resources)
and versioned resource pages listed in the mapping CSV). These candidate
blocks were included in the Terraform parser fixture. KICS v2.2.3 parsed the
file without a parse failure but did not expose those `_v1` resource names in
`input.document[].resource`; the typed queries therefore cannot observe them.
They are explicitly unsupported by this pinned parser run, not covered or
treated as negative/compliant cases.

Ansible workload fixtures exercise inline Pod templates for Deployment,
DaemonSet, StatefulSet, Job, CronJob, and ReplicationController through
`kubernetes.core.k8s` and `k8s`; the host-port and Secret-reference queries
observe each. Namespace queries have narrower positive fixture coverage
(Deployment in `default`, CronJob in `kube-system`) and other workload kinds
remain assessed only as the query predicates permit. KICS attributes inline
Ansible findings to the containing task line (line 64 for the added workload
tasks), not the nested property line. The module supports `definition`,
`resource_definition`, and `inline`; external `src` and template contents
remain outside the observed inline parser shape. The Ansible query accepts the
observed `kubernetes.core.k8s` and `k8s` task keys and inline
`definition`/`resource_definition` object/list forms. For V-242383, only the
query's explicit namespaced-kind allowlist is
selected; a missing namespace is reported unknown and does not imply user
ownership. For V-242417, unknown namespace does not select a system-namespace
Pod, because applicability cannot be safely chosen from that value.

### Managed-cluster provider candidate

V-274882 has a separate Terraform INFO review query for three versioned
provider surfaces assessed 2026-12-31:

* AWS provider 6.75.0, [`aws_eks_cluster`](https://registry.terraform.io/providers/hashicorp/aws/6.75.0/docs/resources/eks_cluster.html):
  `encryption_config.resources` can declare `secrets`.
* Google provider 8.12.0, [`google_container_cluster`](https://registry.terraform.io/providers/hashicorp/google/8.12.0/docs/resources/container_cluster.html):
  `database_encryption.state` and `key_name`.
* AzureRM provider 5.16.0, [`azurerm_kubernetes_cluster`](https://registry.terraform.io/providers/hashicorp/azurerm/5.16.0/docs/resources/kubernetes_cluster.html):
  `key_management_service.key_vault_key_id`.

The pinned KICS parser observed these resource and property shapes. Fixtures
include declared fields, a missing EKS block, a dynamic GKE block, null AWS/GKE
values, an unknown AKS key expression, and an unrelated AWS node group.
V-274882's official check
is more specific: it inspects the Kubernetes API-server
`encryption-provider-config` contents and rejects an identity provider as
first provider. Cloud provider fields do not reveal that file or ordering, so
the signal is only a possible related declaration for manual review.

Other cluster candidates remain unimplemented. EKS `enabled_cluster_log_types`
can identify a declared `audit` channel, and GKE/AKS logging or diagnostic
settings are potential surfaces, but those settings do not establish the
source-required API-server `audit-policy-file`, policy content, audit record
fields, log rotation/retention values, or effective log collection. Likewise,
provider endpoint/TLS settings do not establish the individual component
requirements for the API server, scheduler, controller manager, etcd, or
kubelet. No findings or absent blocks are treated as compliance or violations.

### Host-level Ansible candidates

V-242452 and V-242456 now review declarations for `mode` on the exact
source-listed `/etc/kubernetes/kubelet.conf` and
`/var/lib/kubelet/config.yaml` paths. V-242453 and V-242457 review declared
`owner`/`group` for those paths. The implementation uses Ansible module task
fields for `file`, `copy`, `template`, `assemble`, `get_url`, `lineinfile`,
and `blockinfile` in short and `ansible.builtin` spellings. The module
baseline is ansible-core 2.20.12; versioned [file](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/file_module.html),
[copy](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/copy_module.html),
[template](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/template_module.html),
[assemble](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/assemble_module.html),
[get_url](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/get_url_module.html),
[lineinfile](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/lineinfile_module.html),
and [blockinfile](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/blockinfile_module.html)
documentation were used for module properties and path aliases. KICS reports
the task's module-key line, not effective host-file state. Missing metadata
and expression values remain unknown; a missing `mode` is not replaced with
a guessed module default. A literal target path alone does not establish that
the host is a Kubernetes control-plane or worker node.

Other host controls remain open candidates. V-242406 obtains the
KubeletConfiguration path from the running kubelet's `--config` option, so a
generic file task cannot identify the target without external process/config
evidence. V-242405 and V-242408 require reviewing all manifest files in a
directory; a task on the directory does not establish metadata for its
contents. V-242466/V-242467 require complete `.crt`/`.key` filesystem
coverage, and V-242449/V-242450 derive the CA file through effective kubelet
configuration. Generic service/file/command tasks are not selected without
that source-backed path or Kubernetes-node relationship.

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

The [mapping CSV](kubernetes-stig-mapping.csv) distinguishes each control's
tested workload kinds from broader schema capability. These template checks
do not establish that workload resources create running Pods, their role or
placement, runtime bindings, or effective state. Terraform expression,
unknown, and null behavior is not claimed for every typed workload field
unless a corresponding fixture demonstrates it. A generic manifest's ability
to accept arbitrary objects does not mean typed resources, external Ansible
source files, Helm charts, templates, or provider-managed control-plane
settings are parsed equivalently.

## Test and execution status

The inventory validator optionally reconciles the complete inventory to the
official archive using `python tests/test_kubernetes_stig_inventory.py
--official-archive <zip>`. This was run successfully against the retrieved
archive: all 92 rule versions, titles, full VulnDiscussion requirements,
check content, and fixes matched. `python tests/test_kubernetes_stig.py`
passed all 15 isolated custom queries plus shared typed-workload fixtures.
Focused fixture assertions check the six Terraform resource types and six
inline Ansible workload kinds, exact Terraform host-port lines/keys/messages,
query IDs, parser counters, and observed Ansible task-level attribution. The
shared Terraform fixture also contains documented `_v1` resource types; their
absence from KICS parsed resource results is retained as a tested coverage
gap. The
managed-cluster encryption fixtures assert six provider-specific results,
including null, missing, dynamic, and expression values; host-file fixtures
assert exact paths, unknown/missing metadata, and unselected paths. The full
custom trees also passed:
Terraform 343 parsed files / 49 queries and Ansible 217 parsed files / 48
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
are complete. Eleven controls have tested partial review signals; 81 remain
manual/runtime in this inventory. Provider-typed workload resources other
than the six legacy workload types listed above (including documented `_v1`
resources that KICS v2.2.3 does not expose), cloud-managed-cluster resources
other than the three V-274882 surfaces, and host-level Ansible candidates
other than the exact kubelet file paths remain unassessed or unimplemented.
The current host-level and managed-cluster mappings are review-only and do
not cover effective state or full control requirements.
Terraform generic-manifest expressions that KICS omits from parsed input,
Ansible external files/templates, task execution, live state, effective
authorization, system/user workload role, and organizational approval remain
unobservable or explicit coverage gaps. No finding or absence of findings
establishes compliance.
