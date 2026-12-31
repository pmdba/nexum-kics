# Network Infrastructure Policy STIG coverage assessment

Assessment date: 2026-12-30.

## Source and enumeration status

The scope is the **Network Infrastructure Policy STIG V10R7**. The pinned
mirror XCCDF declares `Release: 7 Benchmark Date: 24 Oct 2024`, status date
`2024-08-02`, and 67 rules. The full title/requirement, control ID, rule ID,
rule version, severity, classification and XCCDF location are recorded in
[`control-inventory.csv`](control-inventory.csv), with one row per control.
The mirror's 67 rules were matched to the 67 inventory rows.

The [official catalog](https://www.cyber.mil/stigs/downloads) search returned
one Network Infrastructure Policy STIG result, V10R7, on 2026-12-30. Its
[linked official archive](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Network_Infrastructure_Policy_V10R7_STIG.zip)
was retrieved that date; SHA-256:
`e9b68e30e49725a3d16242318e7398ed03cab1840513acb064be50332d8a4e97`.
The archive's XCCDF SHA-256 is
`b85ed07db08c0f5c0bcc9948a1b1446f3ae2b450a432c7c0554dc28927590d1d`
and matches the pinned `CyberSecDef/Cyber.Trackr.Live` commit
`2cc594781a66d762afd599fc031adc770feadad0`, XCCDF blob SHA
`0a539dcdf3da306f59ea1b68c070d59a9417af5f`, commit date 2026-04-28. Its
retrieval and provenance are in [`source-manifest.json`](source-manifest.json).

All 67 official rules match the mapping's IDs, versions, severities, titles,
checks and fixes after whitespace normalization. The catalog observation is
dated, not a guarantee about future releases. Source reconciliation does not
make the query mappings or representation coverage complete.

## Control classification and implemented review coverage

There are 47 partially checkable and 20 manual/runtime controls in the
verified 67-control inventory. “Partially checkable” does not mean that the
cloud is applicable. For V-251338, V-251358, V-251360, V-251367 and V-251368, versioned cloud schemas,
KICS parser output and fixtures support the informational observations below.
All query messages identify review signals; neither findings nor their
absence establish compliance, a violation, NIP applicability, or effective
state.

| NIP control | Terraform observations | Ansible observations | Status and remaining evidence |
|---|---|---|---|
| V-251338 — IDPS must monitor unencrypted enclave traffic. | OCI Network Firewall Policy child-rule INSPECT action and intrusion-detection/prevention mode, or unresolved action/mode. | OCI Network Firewall Policy security rule INSPECT action and mode, or unresolved configuration. | Partial review signal only. Does not determine whether an enclave or exception applies, which traffic is monitored, placement, operational status, or compliance. Other providers and modules are unassessed. |
| V-251358 — External network connections must not bypass the enclaves perimeter security. | Reuses existing AWS, Azure, Google Cloud and OCI default Internet-route review queries. Their predicates require explicit Internet/Internet-gateway targets and default or unresolved destinations. | Reuses existing route-table and route-module queries for the same four providers. | Partial review signal only. Does not determine whether an external connection bypasses an enclave perimeter. Associations, chosen routes, appliances, topology, traffic and applicability remain unknown. |
| V-251360 — NAT and private address space within SIPRNet. | Reports AWS, Azure, Google Cloud and OCI NAT gateway declarations. | Reports AWS, Azure and OCI NAT gateway tasks except explicit `state: absent`. | Partial review signal only. Does not establish SIPRNet scope, approved exceptions, deployment or private-address usage. Other NAT and address representations remain unassessed. |
| V-251367 — DPI solution protecting perimeter boundaries. | Reuses the OCI child-rule inspection observation from V-251338 and reviews Google Cloud application-layer security profile types. | Reuses the OCI policy security-rule inspection observation from V-251338. | Partial review signals only. Neither an INSPECT action nor a profile establishes DPI capability, an accepted solution, perimeter association, coverage, or compliance. Other candidates remain unimplemented; assessment is incomplete. |
| V-251368 — A deny-by-default security posture must be implemented for traffic entering and leaving the enclave. | AWS security-group/NACL rules and Network Firewall stateless actions; Azure standalone/inline NSG rules and Firewall Policy filter collections; Google VPC firewall and Network Firewall Policy rules; OCI NSG and security-list rules. | AWS security-group/NACL modules; Azure security-group and Firewall Policy rule-collection modules; Google VPC firewall module; OCI NSG action and security-list modules. | Partial review signal only. Does not infer a deny default, complete ruleset, resource association, enclave scope, effective state or compliance. |

| Remaining control group | Representation reviewed | Status |
|---|---|---|
| V-251335–V-251337 | Google IDS endpoint and Azure Firewall Policy IDPS; Azure Ansible firewall-policy module | Candidate settings verified, but a mapping to the required monitored scope or paths is blocked; other provider/module representations remain unassessed. |
| V-251361, V-251374, V-251376 | AWS Terraform log-group retention and encryption | Generic log groups do not identify the specified logs or offline device backups; other representations remain unassessed. |
| V-251362 | AWS Terraform VPC DHCP options and `amazon.aws.ec2_vpc_dhcp_option` | IPv6 renewal interval is not a verified SIPRNet DHCP-server lease duration; the module documents no lease option. Other representations remain unassessed. |
| Other 35 partially checkable controls | AWS, Azure, Google Cloud, OCI; Terraform and Ansible | Not yet individually investigated in this batch; candidate representation enumeration incomplete. |

The identifiers, exact fields, versions, sources, defaults, unknown handling,
query IDs and fixture mapping for these five controls are in the canonical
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

* **V-251360 NAT declarations (2026-12-30):** Versioned schemas and exact
  properties are linked in the mapping. Terraform reports all four listed
  NAT gateway resource types even with unresolved properties; `count` or
  `for_each` is reported as an unknown instance count. Ansible reports the
  three listed modules and their short aliases; null or templated arguments
  and state are unknown, and a declared `loop` is noted. Explicit `absent`
  is excluded; short-name resolution and actual task execution are unknown.
  The Terraform fixtures produce eight findings and Ansible fixtures eleven,
  including multiple, unrelated, null, expression and dynamic cases.
  Neither query evaluates address ranges, other NAT forms, exceptions, or
  effective routing. Dynamically selected module names are not selectable.
* **V-251367 assessment (2026-12-30):** OCI provider
  [10.1.0 security rule](https://github.com/oracle/terraform-provider-oci/blob/v10.1.0/website/docs/r/network_firewall_network_firewall_policy_security_rule.html.markdown)
  documents required `action`; `INSPECT` inspects for vulnerabilities,
  with `inspection` required for this action and values
  `INTRUSION_DETECTION` and `INTRUSION_PREVENTION`. It documents no default
  for either. The [OCI collection 5.6.0 module](https://github.com/oracle/oci-ansible-collection/blob/v5.6.0/plugins/modules/oci_network_firewall_policy.py)
  documents `security_rules[].action` and `inspection`, and `state` defaults
  to `present`. The matching rule is first in order. Oracle's
  [firewall tutorial](https://docs.oracle.com/en/learn/oci-network-firewall/)
  describes traffic inspection and separate decryption rules, but neither an
  isolated rule nor its mode proves the STIG's accepted solution, capability,
  placement or traffic coverage. Existing INFO queries select INSPECT or
  unresolved actions; unresolved modes remain unknown, and non-INSPECT
  actions are unselected. Ansible additionally reports unresolved rule lists
  and elements and excludes `state: absent`; omitted lists alone are not
  findings. Their separate V-251367 mapping does not merge source controls.
* **V-251367 remaining Terraform candidates:** AWS provider
  [6.75.0 policy](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/networkfirewall_firewall_policy.html.markdown)
  requires `firewall_policy.stateless_default_actions` and
  `stateless_fragment_default_actions`; `aws:forward_to_sfe` forwards
  unmatched packets for stateful inspection, not necessarily every packet.
  `stateful_rule_group_reference` and `tls_inspection_configuration_arn`
  are optional. `deep_threat_inspection` concerns analysis of service logs
  for active-threat-defense managed rule groups, not a DPI enable switch.
  AzureRM [5.16.0 policy](https://github.com/hashicorp/terraform-provider-azurerm/blob/v5.16.0/website/docs/r/firewall_policy.html.markdown)
  has optional `intrusion_detection.mode` (`Off`, `Alert`, `Deny`); no mode
  default is documented there, and policy `sku` defaults to `Standard`.
  The [firewall resource](https://github.com/hashicorp/terraform-provider-azurerm/blob/v5.16.0/website/docs/r/firewall.html.markdown)
  requires `sku_tier` and has optional `firewall_policy_id`.
  Google provider [8.12.0 security profile](https://github.com/hashicorp/terraform-provider-google/blob/v8.12.0/website/docs/r/network_security_security_profile.html.markdown)
  requires `type` and supports `THREAT_PREVENTION`; its location defaults to
  `global`. Google's [application-layer documentation](https://docs.cloud.google.com/firewall/docs/about-app-layer-inspection)
  calls this DPI and describes the required endpoint, association, profile
  group and rule action. Query `40326601-4aab-4830-88fe-277248f7525c`
  reports declared `THREAT_PREVENTION`, `URL_FILTERING`, or
  `WILDFIRE_ANALYSIS` types and unresolved types, while excluding explicit
  `CUSTOM_MIRRORING` and `CUSTOM_INTERCEPT`. These latter profiles may
  involve third-party systems and are not proven to be DPI by their type.
  `type` is required with no documented default. The query's four fixtures
  include the three explicit types, multiple resources, unrelated resources,
  missing, null, expression, invalid, and `for_each` values. It cannot infer
  association, effective paths or compliance. AWS and Azure settings remain
  source-backed review candidates, not implemented V-251367 predicates.
  AWS does not document a default for
  `deep_threat_inspection` in the cited schema. Google Cloud IDS is detection-only and
  requires [packet mirroring](https://docs.cloud.google.com/intrusion-detection-system/docs/overview).
* **V-251367 remaining Ansible candidates:** `azure.azcollection 4.4.0`
  [firewall-policy module](https://github.com/ansible-collections/azure/blob/v4.4.0/plugins/modules/azure_rm_firewallpolicy.py)
  does not expose an intrusion-detection mode; its threat-intelligence
  setting is not an equivalent substitute. Stable release endpoints checked
  2026-12-30 report `amazon.aws 12.2.0`, `azure.azcollection 4.4.0`,
  `google.cloud 1.16.0`, and `oracle.oci 5.6.0`; Terraform stable releases
  are AWS `6.75.0`, AzureRM `5.16.0`, Google `8.12.0`, OCI `10.1.0`.
  The checked latest-release endpoints are
  [AWS provider](https://api.github.com/repos/hashicorp/terraform-provider-aws/releases/latest),
  [AzureRM provider](https://api.github.com/repos/hashicorp/terraform-provider-azurerm/releases/latest),
  [Google provider](https://api.github.com/repos/hashicorp/terraform-provider-google/releases/latest),
  [OCI provider](https://api.github.com/repos/oracle/terraform-provider-oci/releases/latest),
  [amazon.aws](https://api.github.com/repos/ansible-collections/amazon.aws/releases/latest),
  [azure.azcollection](https://api.github.com/repos/ansible-collections/azure/releases/latest),
  [google.cloud](https://api.github.com/repos/ansible-collections/google.cloud/releases/latest),
  and [oracle.oci](https://api.github.com/repos/oracle/oci-ansible-collection/releases/latest).
  Enumeration of other modules and provider representations remains
  incomplete. Generic API modules and dynamically selected module identities
  are not safely selectable by the existing predicate.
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

* **Source:** the catalog-listed V10R7 official archive was retrieved;
  67/67 controls and mapped source text match the official XCCDF and the
  pinned mirror. `python3 tests/test_network_policy_inventory.py
  --official-archive <zip>` repeats the offline archive reconciliation.
* **Image and parser:** pinned Linux AMD64 KICS v2.2.3 identity and actual
  Terraform/Ansible payload shapes verified.
* **NIP query suite:** `python3 tests/test_nip_intrusion_inspection.py`
  checks the shared V-251338/V-251367 OCI observations separately for
  Terraform and Ansible, including exact IDs, counts, messages, file names,
  lines, search keys, and zero parse/query failures. The pinned image's
  payload confirms Terraform resources under `resource` and Ansible
  module arguments under `playbooks[].tasks[]`; expressions and null values
  remain visible when the resource or task is identifiable.
  `python3 tests/test_nip_deny_default_review.py`
  asserts all 17 purpose-specific V-251368 query IDs, isolated report
  counters, positive expected-result line attribution, exact OCI Network
  Firewall, AWS NACL, OCI security-list/firewall-policy findings, and
  negative/unselected fixtures. Two reused AWS Network Firewall query suites
  assert the additional mapped signals. Route queries reused for V-251358 have isolated message,
  line, search-key and count assertions in
  `tests/test_crosscloud_default_routes.py`. The Google DPI profile and NAT
  gateway tests validate four fixture files each per supported representation,
  with eight Google profile, eight Terraform NAT and eleven Ansible NAT
  findings.
* **Full custom-query trees:** `python3 tests/test_custom_query_tree.py`
  validates report version, query IDs, file/query error counters, report totals,
  and that all mapped NIP query IDs are discovered in each platform tree.
  The latest run parsed 303 Terraform files with 35 custom queries and 478
  informational findings, and 153 Ansible files with 22 custom queries and
  353 informational findings; both reports had zero query-execution and
  file-scan failures. Findings are scanner-review outputs, not compliance
  results.
  The full reports additionally matched the OCI inspection, Google profile
  and NAT fixture sets exactly by ID, file, line, search key and message.
  New query IDs and description IDs were checked against repository and
  bundled KICS metadata without collisions.
* The complete isolated fixture suite and inventory consistency
  test passed. The pinned image reports `v2.2.3`; query and description IDs
  are unique across repository metadata.
* The CI workflow runs the inventory test, isolated query fixtures, both full
  custom-query-tree scans, and publishes JSON reports. Checkov and
  `ansible-lint` are not configured in this repository; no results are merged.

Continue representation review for V-251368 (including the gaps above), assess the
other 35 not individually investigated here, and continue the eight scoped
candidate investigations across all providers and modules; verify each
versioned schema and actual parser
shape before implementing; then update the mapping, fixture tests, and reports.
Never infer applicability, approval, effective paths, or compliance from a
finding or clean scan.
