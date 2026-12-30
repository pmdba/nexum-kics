# Network Infrastructure Policy STIG coverage assessment

Assessment date: 2026-12-30.

## Source and enumeration status

The scope is the **Network Infrastructure Policy STIG V10R7**. The pinned
mirror XCCDF declares `Release: 7 Benchmark Date: 24 Oct 2024`, status date
`2024-08-02`, and 67 rules. The full title/requirement, control ID, rule ID,
rule version, severity, classification and XCCDF location are recorded in
[`control-inventory.csv`](control-inventory.csv), with one row per control.
The mirror's 67 rules were matched to the 67 inventory rows.

The primary catalog is <https://www.cyber.mil/stigs/downloads>. The official
archive target is
<https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Network_Infrastructure_Policy_V10R7_STIG.zip>.
That host failed DNS resolution in this environment on 2026-12-30, and the
Cyber Exchange catalog could not be fetched. The public mirror is therefore
the pinned `CyberSecDef/Cyber.Trackr.Live` commit
`2cc594781a66d762afd599fc031adc770feadad0`, XCCDF blob SHA
`0a539dcdf3da306f59ea1b68c070d59a9417af5f`, commit date 2026-04-28. Its
retrieval and provenance are in [`source-manifest.json`](source-manifest.json).

The inventory is complete only for this pinned V10R7 mirror. Source
verification and all NIP mappings are **provisional** until reconciled with
the official archive. Current official release enumeration is **incomplete**:
the unavailable catalog means a newer guide version cannot be ruled out.

## Control classification and implemented review coverage

There are 47 partially checkable and 20 manual/runtime controls in the
provisional 67-control inventory. “Partially checkable” does not mean that the
cloud is applicable. For V-251358 and V-251368 only, versioned cloud schemas,
KICS parser output and fixtures support the informational observations below.
All query messages identify review signals; neither findings nor their
absence establish compliance, a violation, NIP applicability, or effective
state.

| NIP control | Terraform observations | Ansible observations | Status and remaining evidence |
|---|---|---|---|
| V-251358 — External network connections must not bypass the enclaves perimeter security. | Reuses existing AWS, Azure, Google Cloud and OCI default Internet-route review queries. Their predicates require explicit Internet/Internet-gateway targets and default or unresolved destinations. | Reuses existing route-table and route-module queries for the same four providers. | Partial review signal only. Does not determine whether an external connection bypasses an enclave perimeter. Associations, chosen routes, appliances, topology, traffic and applicability remain unknown. |
| V-251368 — A deny-by-default security posture must be implemented for traffic entering and leaving the enclave. | AWS security-group/NACL rules and Network Firewall stateless actions; Azure standalone/inline NSG rules and Firewall Policy filter collections; Google VPC firewall and Network Firewall Policy rules; OCI NSG and security-list rules. | AWS security-group/NACL modules; Azure security-group and Firewall Policy rule-collection modules; Google VPC firewall module; OCI NSG action and security-list modules. | Partial review signal only. Does not infer a deny default, complete ruleset, resource association, enclave scope, effective state or compliance. |

The identifiers, exact fields, versions, sources, defaults, unknown handling,
query IDs and fixture mapping for these two controls are in the canonical
[`network-policy-mapping.csv`](network-policy-mapping.csv). The mappings are
separate by source control even where a query is reused. Current versioned
schemas recorded on 2026-12-30 are AWS provider `6.75.0`, AzureRM `5.16.0`,
Google provider `8.12.0`, OCI provider `10.1.0`, `amazon.aws 12.2.0`,
`azure.azcollection 4.4.0`, `google.cloud 1.16.0`, and `oracle.oci 5.6.0`.
Sources are version-tagged provider/collection documentation and module
source, linked per control in the mapping register.

### Representation gaps and unimplemented controls

The current query set is not an exhaustive enumeration of all cloud APIs,
providers, modules, or IaC syntax:

* The standalone AWS NACL Terraform resource and the Ansible NACL module are
  implemented; AWS `aws_network_acl` inline rules have not yet been assessed
  against parser fixtures.
* AWS Network Firewall stateless policy/rule-group queries are reused for
  V-251368 and have NIP-specific review messages. No corresponding
  `amazon.aws 12.2.0` module was found in the versioned module listing.
  Azure Firewall Policy filter collections are covered in Terraform and
  `azure.azcollection 4.4.0`. Google Network Firewall Policy rules are covered
  in Terraform; the examined `google.cloud 1.16.0` collection exposes the VPC
  firewall module but not a Network Firewall Policy rule module.
* OCI provider `10.1.0` documents the
  `oci_network_firewall_network_firewall_policy_security_rule.action` values;
  OCI Ansible `5.6.0` exposes `oci_network_firewall_policy.security_rules[].action`.
  Terraform and Ansible queries review explicit `ALLOW` rules and report
  missing, null, templated, or dynamic rule actions as unresolved where the
  parser preserves the identifiable resource/task. `INSPECT` is not equated
  with allow. Sources are the versioned provider child-rule documentation and
  [OCI Ansible module](https://github.com/oracle/oci-ansible-collection/blob/v5.6.0/plugins/modules/oci_network_firewall_policy.py).
  The AWS NACL query covers only the standalone
  `aws_network_acl_rule` resource.
* Other versioned representations (including route, firewall, NAT, endpoint,
  logging, and network-device configuration surfaces) have not all been
  enumerated for the 45 remaining partially checkable controls. The 20
  manual/runtime controls continue to require human, operational, physical,
  approval, documentation, or deployment evidence.
* Vendor/device management, MPLS, STP, QoS, multicast, physical protection,
  approved architecture, authorization, traffic roles, and effective
  topology cannot be established from the cloud resource declarations
  covered here. No approved CRL/OCSP allowlist or other organization-specific
  value is invented.

These are explicit coverage gaps, not evidence that the underlying
requirements are impossible to represent. The mapping CSV marks the remaining
controls unverified or manual/runtime with the source-backed rationale and
limitations. Work must continue through individual controls and discovered
representations; exhausting the current candidate list is not proof that all
possible static rules were found.

## KICS image, query loading and parser evidence

The repository pins
`checkmarx/kics@sha256:8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816`.
The image is Linux AMD64 and reports KICS `v2.2.3`. Its bundled libraries
include `/app/bin/assets/libraries/terraform.rego` and
`/app/bin/assets/libraries/ansible.rego`. Observed parser shapes differ:

* Terraform resources appear under
  `input.document[i].resource[resource_type][resource_name]`; single nested
  OCI rule blocks are objects, while repeated blocks can be arrays.
* Ansible tasks appear under
  `input.document[i].playbooks[playbook_index].tasks[task_index]`; module
  arguments are nested under the module key. In the NACL module's positional
  YAML rule lists, KICS v2.2.3 represents each list as an object whose
  `playbooks` key contains the original values.

An explicit custom `-q` points to the custom tree rather than implicitly
including the image's bundled query set. JSON report checks cover
`kics_version`, query IDs, finding counts, `queries_failed_to_execute`,
`files_failed_to_scan`, `files_parsed`, file names, search keys, messages and
line attribution. The CLI's `--ignore-on-exit results` prevents informational
findings from failing the evaluation while report-production, parse, and
query-execution failures remain errors. No infrastructure is deployed or
executed.

## Validation and resume state

* **Source:** 67/67 mirror controls matched; official archive and latest
  release reconciliation blocked, so inventory remains provisional.
* **Image and parser:** pinned Linux AMD64 KICS v2.2.3 identity and actual
  Terraform/Ansible payload shapes verified.
* **NIP query suite:** `python3 tests/test_nip_deny_default_review.py`
  asserts all 17 purpose-specific V-251368 query IDs, isolated report
  counters, positive expected-result line attribution, exact OCI Network
  Firewall, AWS NACL, OCI security-list/firewall-policy findings, and
  negative/unselected fixtures. Two reused AWS Network Firewall query suites
  assert the additional mapped signals.
  mapped signals. Route queries reused for V-251358 have isolated message,
  line, search-key and count assertions in
  `tests/test_crosscloud_default_routes.py`.
* **Full custom-query trees:** `python3 tests/test_custom_query_tree.py`
  validates report version, query IDs, file/query error counters, report totals,
  and that all mapped NIP query IDs are discovered in each platform tree.
  The latest run parsed 287 Terraform files with 32 custom queries and 433
  informational findings, and 145 Ansible files with 20 custom queries and
  319 informational findings; both reports had zero query-execution and
  file-scan failures. Findings are scanner-review outputs, not compliance
  results.
* The complete isolated fixture suite and provisional inventory consistency
  test passed. The pinned image reports `v2.2.3`; query and description IDs
  are unique across repository metadata.
* The CI workflow runs the inventory test, isolated query fixtures, both full
  custom-query-tree scans, and publishes JSON reports. Checkov and
  `ansible-lint` are not configured in this repository; no results are merged.

Resume by reconciling V10R7 against the official zip when reachable; continue
representation review for V-251368 (including the gaps above) and the other
partially checkable controls; verify each versioned schema and actual parser
shape before implementing; then update the mapping, fixture tests, and reports.
Never infer applicability, approval, effective paths, or compliance from a
finding or clean scan.
