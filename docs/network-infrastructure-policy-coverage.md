# Network Infrastructure Policy STIG coverage assessment

Assessment date: 2026-12-30.

## Source and enumeration status

The scope is the **Network Infrastructure Policy STIG V10R7**. The pinned
mirror XCCDF declares `Release: 7 Benchmark Date: 24 Oct 2024`, status date
`2024-08-02`, and 67 rules. The full title/requirement, control ID, rule ID,
rule version, severity, classification and XCCDF location are recorded in
[`control-inventory.csv`](control-inventory.csv), with one row per control.
The mirror's 67 rules were matched to the 67 inventory rows.

The primary catalog is <https://www.cyber.mil/stigs/downloads>. The Cyber
Exchange catalog and official download host could not be resolved in this
environment on 2026-12-30. The exact official archive URL is unverified and is
not recorded as a source. The public mirror is therefore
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
cloud is applicable. For V-251338, V-251358 and V-251368, versioned cloud schemas,
KICS parser output and fixtures support the informational observations below.
All query messages identify review signals; neither findings nor their
absence establish compliance, a violation, NIP applicability, or effective
state.

| NIP control | Terraform observations | Ansible observations | Status and remaining evidence |
|---|---|---|---|
| V-251338 — IDPS must monitor unencrypted enclave traffic. | OCI Network Firewall Policy child-rule INSPECT action and intrusion-detection/prevention mode, or unresolved action/mode. | OCI Network Firewall Policy security rule INSPECT action and mode, or unresolved configuration. | Partial review signal only. Does not determine whether an enclave or exception applies, which traffic is monitored, placement, operational status, or compliance. Other providers and modules are unassessed. |
| V-251358 — External network connections must not bypass the enclaves perimeter security. | Reuses existing AWS, Azure, Google Cloud and OCI default Internet-route review queries. Their predicates require explicit Internet/Internet-gateway targets and default or unresolved destinations. | Reuses existing route-table and route-module queries for the same four providers. | Partial review signal only. Does not determine whether an external connection bypasses an enclave perimeter. Associations, chosen routes, appliances, topology, traffic and applicability remain unknown. |
| V-251368 — A deny-by-default security posture must be implemented for traffic entering and leaving the enclave. | AWS security-group/NACL rules and Network Firewall stateless actions; Azure standalone/inline NSG rules and Firewall Policy filter collections; Google VPC firewall and Network Firewall Policy rules; OCI NSG and security-list rules. | AWS security-group/NACL modules; Azure security-group and Firewall Policy rule-collection modules; Google VPC firewall module; OCI NSG action and security-list modules. | Partial review signal only. Does not infer a deny default, complete ruleset, resource association, enclave scope, effective state or compliance. |

| Remaining control group | Representation reviewed | Status |
|---|---|---|
| V-251335–V-251337 | Google IDS endpoint and Azure Firewall Policy IDPS; Azure Ansible firewall-policy module | Candidate settings verified, but a mapping to the required monitored scope or paths is blocked; other provider/module representations remain unassessed. |
| V-251367 | Azure Firewall Policy IDPS; Azure Ansible firewall-policy module | Existing query does not establish an equivalent DPI deployment; other representations remain unassessed. |
| V-251361, V-251374, V-251376 | AWS Terraform log-group retention and encryption | Generic log groups do not identify the specified logs or offline device backups; other representations remain unassessed. |
| V-251362 | AWS Terraform VPC DHCP options and `amazon.aws.ec2_vpc_dhcp_option` | IPv6 renewal interval is not a verified SIPRNet DHCP-server lease duration; the module documents no lease option. Other representations remain unassessed. |
| Other 36 partially checkable controls | AWS, Azure, Google Cloud, OCI; Terraform and Ansible | Not yet individually investigated in this batch; candidate representation enumeration incomplete. |

The identifiers, exact fields, versions, sources, defaults, unknown handling,
query IDs and fixture mapping for these three controls are in the canonical
[`network-policy-mapping.csv`](network-policy-mapping.csv), which also records
the full source check and fix text for every rule with whitespace normalized.
The mappings are separate by source control even where a query is reused. Current versioned
schemas recorded on 2026-12-30 are AWS provider `6.75.0`, AzureRM `5.16.0`,
Google provider `8.12.0`, OCI provider `10.1.0`, `amazon.aws 12.2.0`,
`azure.azcollection 4.4.0`, `google.cloud 1.16.0`, and `oracle.oci 5.6.0`.
Sources are version-tagged provider/collection documentation and module
source, linked per control in the mapping register.

### Representation gaps and unimplemented controls

The current query set is not an exhaustive enumeration of all cloud APIs,
providers, modules, or IaC syntax:

* The standalone AWS NACL Terraform resource, Terraform
  `aws_network_acl.ingress`/`egress` inline rules, and the Ansible NACL module
  are implemented. In
  [AWS provider 6.75.0](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/network_acl.html.markdown)
  those optional attributes support attribute-as-blocks syntax; each rule
  requires `action` and `protocol`. No empty or missing collection implies a
  complete effective deny policy. The review predicate selects
  explicit `allow` and unresolved actions or collections, excludes explicit
  `deny`. The pinned parser preserves single blocks as objects and repeated
  blocks and attribute-as-block lists as arrays; tested fixtures include
  null, expression, and dynamic forms. It cannot
  establish enclave applicability, associations, rule order, effective policy,
  or traffic. Schema source rechecked and parser verified 2026-12-30.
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
* Other versioned representations (including route, firewall, NAT, endpoint,
  logging, and network-device configuration surfaces) have not all been
  enumerated for the 44 remaining unmapped partially checkable controls. The 20
  manual/runtime controls continue to require human, operational, physical,
  approval, documentation, or deployment evidence.
* V-251335–V-251337: Azure Firewall Policy IDPS mode and Google Cloud IDS
  endpoint settings exist, but their existing queries do not establish that
  specified segments or ingress/egress traffic are monitored. V-251367
  permits several deep-packet-inspection solution types; an IDPS mode review
  is not an equivalent perimeter-deployment check. For V-251361/V-251374,
  generic AWS log-group retention does not identify DHCP audit logs or syslog
  or prove offline retention; V-251362's AWS IPv6 DHCP renewal interval does
  not establish SIPRNet server lease duration. V-251376 cannot select offline
  network-device configuration backups from a generic AWS log group. These
  candidate assessments are recorded in the per-control mapping, not treated
  as exhaustive provider/module reviews.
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
  assert the additional mapped signals. Route queries reused for V-251358 have isolated message,
  line, search-key and count assertions in
  `tests/test_crosscloud_default_routes.py`.
* **Full custom-query trees:** `python3 tests/test_custom_query_tree.py`
  validates report version, query IDs, file/query error counters, report totals,
  and that all mapped NIP query IDs are discovered in each platform tree.
  The latest run parsed 295 Terraform files with 33 custom queries and 462
  informational findings, and 149 Ansible files with 21 custom queries and
  342 informational findings; both reports had zero query-execution and
  file-scan failures. Findings are scanner-review outputs, not compliance
  results.
* The complete isolated fixture suite and provisional inventory consistency
  test passed. The pinned image reports `v2.2.3`; query and description IDs
  are unique across repository metadata.
* The CI workflow runs the inventory test, isolated query fixtures, both full
  custom-query-tree scans, and publishes JSON reports. Checkov and
  `ansible-lint` are not configured in this repository; no results are merged.

Resume by reconciling V10R7 against the official zip when reachable; continue
representation review for V-251368 (including the gaps above), assess the
other 36 not individually investigated here, and continue the eight scoped
candidate investigations across all providers and modules; verify each
versioned schema and actual parser
shape before implementing; then update the mapping, fixture tests, and reports.
Never infer applicability, approval, effective paths, or compliance from a
finding or clean scan.
