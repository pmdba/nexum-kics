# Cloud Mission Owner Network SRG: query coverage

The target is Impact Level 5 application and networking IaC, not enterprise
resources. These queries are **informational review signals**, not STIG
findings or compliance determinations. The guide requires continuous monitoring
and protection; it does not prescribe these individual cloud logging settings
or a particular Azure Firewall Policy setting.
Alternate monitoring may cover traffic even when this particular rule's logging
is disabled. Conversely, enabling logging alone does not establish monitoring,
protection, or coverage.

The Cloud SRG V1R2 control text was read from the
[XCCDF mirror pinned to a commit](https://github.com/CyberSecDef/Cyber.Trackr.Live/blob/48113e8742138b4e6f0ac6d0c2e4919a535a97ad/cyber.trackr.live/resources/data/stig/U_Cloud_Computing_Mission_Owner_NET_SRG_V1R2_Manual-xccdf.xml).
The official Cyber Exchange archive is still inaccessible and has not been
reconciled against the mirror. Treat all mappings as provisional until that
verification is possible.
On 2026-12-31 the recorded official archive URL returned HTTP 404 to a
HEAD request. This does not establish that the guide has no other official
download location; the Cyber Exchange catalog must still be reconciled.

## Mapping

| KICS UUID | Representation and version | Observation | Source controls |
|---|---|---|---|
| `42ba38a3-0a52-4ede-9f86-f3e3e760e949` | Terraform `hashicorp/google` 8.12.0, `google_compute_firewall` | Declared VPC firewall rule logging is explicitly disabled, omitted, or unresolved. | V-259868 for ingress; V-259869 for egress. |
| `6ca4dba2-7c6b-46c5-b49d-d20e3460e4bf` | Ansible `google.cloud` 1.16.0, `google.cloud.gcp_compute_firewall` or `gcp_compute_firewall` | Declared VPC firewall task logging is explicitly disabled, omitted, or unresolved. | V-259868 for ingress; V-259869 for egress. |
| `f8105c4b-8010-4698-bb52-4d2e6501e0d1` | Terraform `hashicorp/aws` 6.75.0, `aws_vpc_security_group_ingress_rule` or `aws_vpc_security_group_egress_rule` | All-protocol or unresolved rule, with direction retained. | V-259863; boundary applicability and effective stack unverified. |
| `a129d7c6-4902-4a45-aa7e-fb5e69f453e5` | Ansible `amazon.aws` 12.2.0, `amazon.aws.ec2_security_group` or `ec2_security_group` | All-protocol or unresolved ingress/egress rule or rule list, with direction retained. | V-259863; boundary applicability and effective stack unverified. |
| `12a09bf5-dc8e-4e16-ae7e-6b81d7317009` | Terraform `hashicorp/google` 8.12.0, `google_compute_firewall` | All-protocol or unresolved `allow` block, retaining direction and disabled state. | V-259863 for either direction; V-259866 for ingress; unknown direction requires review of both. |
| `138a05c9-c6e1-4f4d-98be-77b47e68d9c1` | Ansible `google.cloud` 1.16.0, `google.cloud.gcp_compute_firewall` or `gcp_compute_firewall` | All-protocol or unresolved `allowed` list, retaining direction, disabled state and task state. | V-259863 for either direction; V-259866 for ingress; unknown direction requires review of both. |
| `48d1c32f-637d-4b40-9f5b-b35e522f09d0` | Terraform `hashicorp/azurerm` 5.16.0, `azurerm_network_security_rule` | All-protocol or unresolved allowed rule, retaining direction and access. | V-259863 for either direction; V-259866 for inbound; unknown direction requires review of both. |
| `fde9a2c6-5054-4719-8117-755827a2872d` | Ansible `azure.azcollection` 4.4.0, `azure.azcollection.azure_rm_securitygroup` or `azure_rm_securitygroup` | All-protocol or unresolved allowed rule or unresolved rule list, retaining direction and task state where known. | V-259863 for either direction; V-259866 for inbound; unknown direction requires review of both. |
| `30f751a7-645e-49d5-9318-9d83df274e54` | Terraform `oracle/oci` 10.1.0, `oci_core_network_security_group_security_rule` | All-protocol or unresolved rule, retaining direction. | V-259863 for either direction; V-259866 for ingress; unknown direction requires review of both. |
| `be9eeb61-75d8-421a-b857-09214ecac40a` | Ansible `oracle.oci` 5.6.0, `oracle.oci.oci_network_security_group_security_rule_actions` or `oci_network_security_group_security_rule_actions` | All-protocol or unresolved add/update rule, action or rule list. | V-259863 for either direction; V-259866 for ingress; unknown direction requires review of both. |
| `e806f054-0f68-4ad8-83e8-a3b4f20f04d9` | Terraform `hashicorp/aws` 6.75.0, `aws_route` | Explicit internet-gateway target with a default or unresolved destination. | V-259864; application applicability and security-stack traversal unverified. |
| `45552ebc-60e8-485e-802d-554b673bb959` | Ansible `amazon.aws` 12.2.0, `amazon.aws.ec2_vpc_route_table` or `ec2_vpc_route_table` | Explicit internet-gateway route with a default or unresolved destination; unknown task state remains visible. | V-259864; application applicability and security-stack traversal unverified. |
| `fbfd5bb0-77b7-42c1-961e-939288eeffdd` | Terraform `hashicorp/azurerm` 5.16.0, `azurerm_route` | Literal `Internet` next hop and default or unresolved IPv4/IPv6 address prefix. | V-259864; route-table association, application scope and CAP/VDSS traversal unverified. |
| `a9ef1552-7f11-4cfb-8290-75a7e00507da` | Ansible `azure.azcollection` 4.4.0, `azure.azcollection.azure_rm_route` or `azure_rm_route` | Literal `internet` next hop and default or unresolved address prefix; task state retained and absent excluded. | V-259864; route-table association, application scope and CAP/VDSS traversal unverified. |
| `692acdc7-1c35-4ba6-8371-9bd5f7c93990` | Terraform `hashicorp/google` 8.12.0, `google_compute_route` | Default or unresolved IPv4 `dest_range` with literal default-internet-gateway or unresolved gateway. | V-259864; network/tag applicability, route selection and CAP/VDSS traversal unverified. |
| `fc2b0d1e-4dcf-48ae-8609-3c83c0834668` | Ansible `google.cloud` 1.16.0, `google.cloud.gcp_compute_route` or `gcp_compute_route` | Default or unresolved IPv4 `dest_range` with literal default-internet-gateway or unresolved gateway; absent tasks excluded. | V-259864; network/tag applicability, route selection and CAP/VDSS traversal unverified. |
| `495c33a7-6a13-4330-b55d-2b4576cc4a5b` | Terraform `oracle/oci` 10.1.0, `oci_core_route_table` | Route rule with explicit internet-gateway reference/OCID or unknown target and default or unresolved CIDR destination. | V-259864; route-table/subnet association, gateway state, application scope and CAP/VDSS traversal unverified. |
| `76935d89-b20b-4109-a44f-bf5eef183d60` | Ansible `oracle.oci` 5.6.0, `oracle.oci.oci_network_route_table` or `oci_network_route_table` | Route rule with explicit internet-gateway OCID/reference or unknown target and default or unresolved CIDR destination; absent tasks excluded. | V-259864; route-table/subnet association, gateway state, application scope and CAP/VDSS traversal unverified. |
| `d7817d9d-4fa4-4b28-bcc5-b32f915c7a34` | Terraform `hashicorp/aws` 6.75.0, `aws_vpc_security_group_ingress_rule` | All-protocol or unresolved ingress protocol is declared. | V-259866; traffic roles and effective separation unverified. |
| `cdc7aae5-7b9f-4db6-9f8f-787ca04c5b33` | Ansible `amazon.aws` 12.2.0, `amazon.aws.ec2_security_group` or `ec2_security_group` | All-protocol or unresolved ingress protocol, or unresolved ingress rule list. | V-259866; traffic roles and effective separation unverified. |
| `22f0cd27-9a11-430b-b599-efc5d8020825` | Terraform `hashicorp/google` 8.12.0, `google_cloud_ids_endpoint` | Minimum alert severity is above `INFORMATIONAL` or unresolved, or threat exceptions are declared, omitted or unresolved. | V-259867; informational review only. |
| `2b81fcb8-c59a-4ebd-a350-82e5fb5c5aa4` | Terraform `hashicorp/azurerm` 5.16.0, `azurerm_firewall_policy` | `intrusion_detection.mode` is `Off`, `Alert`, omitted, null, dynamic, or unresolved. | V-259867; informational review only. |
| `36b6352a-615f-4229-8815-40a2192ea633` | Terraform `hashicorp/azurerm` 5.16.0, `azurerm_firewall_policy` | `intrusion_detection.traffic_bypass` is declared, a signature override has `Off` or `Alert` state, or exceptions are unresolved. | V-259867; informational review only. |
| `c641571b-9cb2-4686-b3d2-9d72d0e86b66` | Terraform `hashicorp/aws` 6.75.0, `aws_networkfirewall_firewall_policy` | Stateless packet or fragment default passes traffic, or action/configuration is unresolved. | V-259867; informational review only. |
| `50c94d67-8991-45ed-94ce-edb45bb77a3b` | Ansible `community.aws` 12.1.0, `community.aws.networkfirewall_policy` or `networkfirewall_policy` | Stateless packet or fragment default passes traffic, or action/task state is unresolved. | V-259867; informational review only. |
| `1c155001-eb9b-4633-81bc-6bd410b4cad2` | Terraform `hashicorp/aws` 6.75.0, `aws_networkfirewall_rule_group` | Stateless matching-rule action passes traffic or is unresolved; missing/dynamic rule configuration is unresolved. | V-259867; informational review only. |
| `65ada6a2-a6d1-4c7d-bc80-e215d1bda5af` | Terraform `hashicorp/aws` 6.75.0, `aws_inspector2_enabler` | EC2 scan type is not declared or scan types/account scope are unresolved in a declared enabler. | V-259865; applicability and scanner qualification unverified, informational review only. |
| `8fe260ad-12dc-4e72-b9b7-ebbc41c9f169` | Terraform `hashicorp/aws` 6.75.0, `aws_networkfirewall_tls_inspection_configuration` | Outbound server-certificate revoked or unknown-status action is `PASS`, omitted, or unresolved; or applicable configuration is unresolved. | V-259870; applicability unverified, informational review only. |
| `9331dcdb-1610-4470-8d9d-4acf2b388871` | Terraform `hashicorp/aws` 6.75.0, `aws_lb_listener` | Declared mutual authentication ignores client-certificate expiry, or its mode, expiry setting or block is unresolved. | V-259870; time-validity context only, applicability and revocation unverified. |
| `aa6a24f8-4f52-4695-a55d-c494bdd8b68a` | Terraform `hashicorp/aws` 6.75.0, `aws_lb_listener` | Declared mutual authentication requires review of client validation and approved revocation source. | V-259871; applicability and approved revocation checking unverified, informational review only. |
| `b9e8603e-01ba-455c-9e83-28b1e638210e` | Terraform `hashicorp/aws` 6.75.0, `aws_lb_trust_store_revocation` | Declared revocation source and literal, missing or unresolved S3 location, object-version and trust-store fields. | V-259871; content, approval, applicability, association and runtime checking unverified, informational review only. |
| `084f38a8-9257-40b6-9618-1565a44f60b4` | Terraform `hashicorp/aws` 6.75.0, `aws_networkfirewall_logging_configuration` | `ALERT` or `FLOW` logging is not declared, or log configuration is unresolved. | V-259868 and V-259869, independently; direction is not determined. |
| `b06ce406-b386-4330-9f6a-c4377c468ce7` | Terraform `oracle/oci` 10.1.0, `oci_logging_log` | For a literal `flowlogs` source, `is_enabled` is false, missing, or unresolved. | V-259868 and V-259869, independently; direction is not determined. |
| `cbf8d8b6-11e6-433e-af46-14044e5c22c3` | Ansible `oracle.oci` 5.6.0, `oracle.oci.oci_logging_log` or `oci_logging_log` | For a literal `flowlogs` source, `is_enabled` is false, missing, or unresolved, or task state is unresolved. | V-259868 and V-259869, independently; direction is not determined. |
| `fd738131-1af9-41b6-9a18-419cce20244c` | Terraform `hashicorp/azurerm` 5.16.0, `azurerm_network_watcher_flow_log` | Declared flow log `enabled` is false, missing or unresolved. | V-259868 and V-259869, independently; target and direction are not determined. |

For the Google queries, the finding's `direction` identifies the relevant control: `INGRESS` maps to
V-259868 and `EGRESS` to V-259869. Both representations document `INGRESS` as
the default. If direction is an expression or otherwise unresolved, neither
control can be selected definitively; review both possibilities. These are
separate control requirements even when both use the same query. There is no
claim that the source requires every firewall rule to log.

Source controls:

* **V-259863 / SRG-NET-000205-CLD-000085**: for applicable dedicated
  infrastructure, restrict inbound and outbound traffic between IaaS/PaaS
  and BCAP/ICAP with a security stack. Individual security-group rules do
  not establish boundary identity, placement, effective restrictions or
  applicability.
* **V-259864 / SRG-NET-000205-CLD-000090**: internet-facing mission
  applications must traverse CAP and VDSS before communicating with the
  internet. A declared internet-gateway route does not establish application
  exposure, effective traffic paths or CAP/VDSS traversal.
* **V-259867 / SRG-NET-000383-CLD-000105**: configure an IDPS protecting DoD
  VMs, services and applications. The source check requires review of the
  SLA and architecture, monitor placement, and an encrypted connection to
  the CSSP; a firewall policy does not establish those conditions.
* **V-259865 / SRG-NET-000205-CLD-000095**: configure ACAS or a solution
  meeting DoD scanning and reporting requirements. The source check also
  requires flaw-remediation information to be communicated to the CSSP.
  Declaring a scan type does not establish any of these conditions.
* **V-259866 / SRG-NET-000205-CLD-000100**: maintain logical separation of
  management and data traffic. A security-group rule permitting all
  protocols does not identify either traffic role or establish separation.
* **V-259868 / SRG-NET-000390-CLD-000110**: continuously monitor and protect
  inbound communications against unusual or unauthorized activity.
* **V-259869 / SRG-NET-000391-CLD-000115**: continuously monitor outbound
  communications to other systems and enclaves against unusual or
  unauthorized activity.
* **V-259870 / SRG-NET-000580-CLD-000070**: configure certificate path
  validation using OCSP or CRLDP so revoked user and machine credentials
  cannot establish sessions. The source discussion includes time validity
  among path-validation checks. Neither an outbound server-certificate
  setting nor a client-certificate expiry setting establishes revocation
  checking or the full requirement.
* **V-259871 / SRG-NET-000580-CLD-000075**: use a DoD-approved OCSP
  responder or CRL for PKI authentication, with CAC/PKI access requirements
  that vary by user and impact level. A listener mode does not establish an
  approved revocation source or that this access policy is satisfied.

Provider documentation:
[Terraform 8.12.0](https://github.com/hashicorp/terraform-provider-google/blob/v8.12.0/website/docs/r/compute_firewall.html.markdown),
[Ansible module source v1.16.0](https://github.com/ansible-collections/google.cloud/blob/v1.16.0/plugins/modules/gcp_compute_firewall.py),
and [Google's logging behavior](https://docs.cloud.google.com/firewall/docs/manage-vpc-firewall-rules-logging).
These versions were the latest GitHub releases observed on 2026-12-30; later
versions are not implicitly supported. No provider, collection, or cloud
resources are installed, authenticated to, or deployed by the tests.

## Predicate and limitations

### Google Cloud firewall protocol review

The [Google Terraform 8.12.0 firewall resource](https://github.com/hashicorp/terraform-provider-google/blob/v8.12.0/website/docs/r/compute_firewall.html.markdown)
uses `allow` blocks containing `protocol`; the
[Google Ansible 1.16.0 firewall module](https://github.com/ansible-collections/google.cloud/blob/v1.16.0/plugins/modules/gcp_compute_firewall.py)
uses an `allowed` list containing `ip_protocol`. Both support `all`,
named specific protocols and protocol numbers. The queries report one
informational finding per firewall or task when any allow entry is `all`
or its protocol/list is unknown, including partially unresolved lists.
When both are present the finding says `all and unknown`; this does not
hide the unresolved entry. Terraform dynamic `allow` blocks are unknown.
Missing or null protocol, expression-valued, non-list/non-object, invalid
or unsupported values are unknown. Terraform accepts single and repeated
blocks as parsed by pinned KICS. Numeric protocol strings from 0 to 255 and
the documented named protocols are treated as specific; malformed or
unsupported values are unknown, not compliant.

An omitted direction uses the documented `INGRESS` default; explicit null,
expression and unsupported direction are unknown. A literal disabled rule
is excluded, omitted disabled means false, and unresolved disabled state is
reported in selected findings. Ansible `state: absent` is excluded, omitted
state means present, and unresolved state remains visible. An absent `allow`
or `allowed`, an empty list, and deny-only rules do not produce findings;
that is not evidence that the effective rule is compliant. Rule selectors,
priorities, network attachment, effective policy, source/destination ranges,
traffic roles and BCAP/ICAP applicability are not evaluated. Hierarchical
firewall policies, other firewall representations, module expansion, and
Ansible locations skipped by KICS's task helper are not covered. The
separate logging reviews remain independent.

### Cross-cloud default internet route reviews

The route queries report only the observed declarations described in the
mapping. They do not determine whether a route is attached to an application,
selected as an effective route, enabled, reachable, or permitted by another
security control. A review finding is not evidence that a mission application
communicates directly with the public internet or lacks CAP/VDSS traversal;
absence of a finding does not prove a protected path.
They extend the AWS default-route review to route resources verified in Azure,
Google Cloud and OCI; this is not exhaustive coverage of every cloud route
resource, control plane or IaC syntax.

* **Azure:** AzureRM 5.16.0 `azurerm_route` requires `address_prefix` and
  `next_hop_type`; the provider documents `Internet` as one hop type. The
  Azure Ansible 4.4.0 `azure_rm_route` module exposes those same fields,
  lower-case hop choices, and `state` default `present`. The queries require
  a literal Internet next hop and match a default IPv4/IPv6 prefix or a
  missing, null, expression-valued or invalid prefix. Specific non-default
  prefixes and other explicit hop types do not match. Ansible absent tasks
  are excluded; unknown state remains in the finding. An unknown next-hop
  type is not selected because the rule cannot establish Internet intent.
  The `route_table_name` relationship is not joined to subnet associations.
* **Google Cloud:** Google provider 8.12.0 `google_compute_route` requires
  `dest_range`; `next_hop_gateway` supports the documented default internet
  gateway URL/string. The `google.cloud` 1.16.0 `gcp_compute_route` module
  has the same fields, with `state` default `present`. The Terraform query
  selects a default or unresolved destination where the internet gateway is
  literal or unresolved; the Ansible query does likewise and excludes
  `state: absent`. Known alternate next-hop fields (instance, IP, VPN tunnel,
  or ILB) are excluded rather than mislabeled as internet paths. An omitted
  gateway on a default route remains unknown. Only IPv4 is supported by this
  route resource/module. Route priority, network, tags, next-hop operation,
  route selection, hierarchical policy and effective attachments are not
  evaluated.
* **OCI:** OCI provider 10.1.0 `oci_core_route_table.route_rules` identifies
  destination/`cidr_block` and `network_entity_id`; OCI Ansible 5.6.0
  `oci_network_route_table.route_rules` supports the same rule structure.
  The queries select default or unknown CIDR destinations with an internet
  gateway OCID/reference or unresolved target. Literal unrelated target
  identifiers and service-CIDR destinations are excluded. Supplying both
  deprecated `cidr_block` and `destination` makes destination status
  unknown. Missing values, expressions and malformed destinations remain
  unknown. Ansible `state: absent` is excluded. No route table is joined to a
  VCN, subnet, gateway state or application. Dynamic rules and values
  resolved outside the scan remain unsupported.

### Azure NSG protocol and flow-log reviews

The [AzureRM 5.16.0 security rule](https://github.com/hashicorp/terraform-provider-azurerm/blob/v5.16.0/website/docs/r/network_security_rule.html.markdown)
requires `protocol`, `access` and `direction`; `*` means all protocols.
The [Azure Ansible 4.4.0 module](https://github.com/ansible-collections/azure/blob/v4.4.0/plugins/modules/azure_rm_securitygroup.py)
accepts a `rules` list and defaults omitted `protocol`, `access`, and
`direction` to `*`, `Allow`, and `Inbound`, respectively. The queries report
all-protocol or unknown protocol when access is not explicitly `Deny`.
Terraform missing, null, expression and unsupported values are unknown;
Ansible explicit nulls and expressions are unknown rather than defaults.
Ansible unresolved rule lists are reported and absent-state tasks excluded;
an omitted `rules` list does not assert anything about existing rules.
Unknown task state is retained in the finding. No inference is made from
source/destination restrictions, priorities, subnet/NIC attachment, traffic
roles or boundary identity. Terraform inline NSG rules, Ansible `default_rules`,
later plays or handlers that KICS's task helper does not expose, and dynamic
rule construction are outside this query's coverage.

The [AzureRM 5.16.0 flow-log resource](https://github.com/hashicorp/terraform-provider-azurerm/blob/v5.16.0/website/docs/r/network_watcher_flow_log.html.markdown)
requires `enabled`. The query reports `false` or unknown (including missing,
null and expressions), but not literal `true`. It examines only declared flow
logs, not their target type or associations; no finding does not prove a flow
log exists, covers a direction, or is operating. Monitoring and protection
remain independent runtime requirements. The provider states that new NSG
flow logs cannot be created after July 30, 2025; this query does not recommend
creating them. The examined Azure Ansible collection's
[`azure_rm_networkwatcher`](https://github.com/ansible-collections/azure/blob/v4.4.0/plugins/modules/azure_rm_networkwatcher.py)
does not expose flow-log configuration; no Ansible equivalent is claimed.

### OCI NSG protocol review

The [OCI Terraform 10.1.0 NSG rule](https://github.com/oracle/terraform-provider-oci/blob/v10.1.0/website/docs/r/core_network_security_group_security_rule.html.markdown)
requires `direction` and `protocol`; `all` permits all IP protocols and a
protocol number selects a specific protocol. The
[OCI Ansible 5.6.0 action module](https://github.com/oracle/oci-ansible-collection/blob/v5.6.0/plugins/modules/oci_network_security_group_security_rule_actions.py)
uses `security_rules` for `add` and `update`, with the same fields.
The queries report `all` and unresolved, missing, null, expression or
unsupported protocols; decimal strings from 0 through 255 are treated as
specific protocols. Direction is retained or marked unknown. Ansible reports
an unresolved, missing or partially unresolved list and unknown action;
literal `remove` is excluded. Empty lists are not evidence of effective
filtering. Source/destination selectors, rule validity, stateless behavior,
NSG attachment, traffic roles and boundary applicability are not evaluated.
Other OCI rule representations, dynamic blocks and locations omitted by
KICS's Ansible task helper are not covered. No finding establishes separation
or an effective boundary security stack.

### AWS boundary traffic protocol review

The [Terraform AWS provider 6.75.0 ingress](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/vpc_security_group_ingress_rule.html.markdown)
and [egress](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/vpc_security_group_egress_rule.html.markdown)
resources use `ip_protocol = "-1"` for all protocols and port ranges.
The [Ansible `amazon.aws` 12.2.0 security-group module](https://github.com/ansible-collections/amazon.aws/blob/12.2.0/plugins/modules/ec2_security_group.py)
uses `rules` for inbound and `rules_egress` or its `egress_rules` alias for
outbound. It normalizes `proto: all` and `proto: -1` to all protocols.
These versions were the latest stable releases observed on 2026-12-30.

The Terraform query reports all-protocol and missing, null, expression-valued
or unsupported protocol values for declared ingress and egress resources.
It preserves direction and marks non-null port attributes with `-1` as
unknown configuration because the provider says not to define them. The
Ansible query reports individual all-protocol or unresolved-protocol rules
with their direction and rule index. An omitted `proto` defaults to `tcp` and
is not reported. Missing rule lists are `not declared`; null, expression,
non-list and partially unresolved lists are `unknown`. If both egress aliases
are present, their combined configuration is unknown rather than choosing an
alias. Empty lists are statically declared, not proof of effective filtering.
Literal `state: absent` is excluded; omitted state uses the module's
`present` default and unknown state is shown in findings.

The Ansible documentation describes an assumed default all-out rule when
egress is omitted, but its implementation handles existing and newly created
groups differently. The query therefore reports omitted egress as not
declared and does not claim that a default is actually installed. The query
does not evaluate purge options, prior state, or tasks not selected by the
bundled helper.

These are informational review signals for V-259863, **not** findings that
the boundary permits unrestricted traffic. An all-protocol rule can restrict
sources or destinations and other controls may apply. The queries do not
identify BCAP/ICAP connections, security-stack placement, dedicated
infrastructure, subnet associations, packet paths, effective rules or runtime
behavior. They do not prove applicability or compliance. Known non-all
protocols are outside the predicate, not proof of adequate restrictions;
inline Terraform security groups, legacy security-group rules and other
providers are not evaluated. Absent resources and unscanned IaC are not
detected. Ansible role/includes, loops, inventory, templates and task
ordering are not resolved; the helper can skip later plays, handlers and
other task locations. Short names depend on collection resolution. Invalid
or incomplete fixtures do not represent deployable configurations.

The inbound observation deliberately overlaps the separate V-259866
all-protocol ingress query: boundary restriction and management/data
separation are distinct controls and neither result substitutes for the
other.

### AWS all-protocol ingress separation review

The [Terraform AWS provider 6.75.0 ingress-rule resource](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/vpc_security_group_ingress_rule.html.markdown)
uses `ip_protocol = "-1"` to specify all protocols and port ranges.
The [Ansible `amazon.aws` 12.2.0 security-group module](https://github.com/ansible-collections/amazon.aws/blob/12.2.0/plugins/modules/ec2_security_group.py)
accepts ingress `rules` with `proto: all` or `proto: -1`; its implementation
normalizes those to all protocols. These were the latest stable versions
observed on 2026-12-30.

The Terraform query reports all-protocol ingress and missing, null,
expression-valued or unsupported protocol values. For `-1`, non-null
`from_port` or `to_port` makes the configuration unknown because the
provider documentation says those values should not be defined. The
Ansible query reports individual all-protocol or unresolved-protocol ingress
rules; omitted `proto` defaults to `tcp` and is not reported. A null or
expression-valued protocol is unknown. A declared non-list ingress rules
value or a list containing a non-object item produces a separate
group-level unknown finding, even when other rules can be reviewed. Missing
`rules` is not selected. Literal `state: absent` is excluded; omitted state
uses the module's `present` default, and unknown state is shown in findings.
Findings identify individual Terraform resources or Ansible rule indexes
and lines.

These are informational review signals for V-259866, not a conclusion that
management and data traffic are mixed. The queries do not classify port
numbers, source addresses, workloads, interfaces or traffic as management
or data. A broad ingress rule may be unrelated to one or both traffic
roles, and other controls may enforce separation. The queries do not
establish attachment, reachability, effective rules, deployed state or
runtime behavior. The negative fixtures are outside this narrow predicate,
not evidence of separation. Narrower protocol rules, inline Terraform
security groups, Terraform legacy security-group rules, egress rules and
other cloud resources are not evaluated. Absent resources and unscanned IaC
are not detected.

Ansible roles/includes, task ordering, loops, inventory and templates are
not resolved. The bundled task helper can skip later plays, handlers and
other task locations; a short module name depends on target collection
resolution. Missing required properties and invalid values in fixtures are
not deployable configurations.

### AWS internet-gateway default routes

The [Terraform AWS provider 6.75.0 `aws_route` resource](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/route.html.markdown)
accepts `destination_cidr_block`, `destination_ipv6_cidr_block` or
`destination_prefix_list_id` and a target such as `gateway_id`. The latter
can identify either an internet gateway or a virtual private gateway.
The [Ansible `amazon.aws` 12.2.0 route-table module](https://github.com/ansible-collections/amazon.aws/blob/12.2.0/plugins/modules/ec2_vpc_route_table.py)
accepts a `routes` list with `dest` and `gateway_id`; its `igw` alias
identifies the VPC internet gateway. These were the latest stable versions
observed on 2026-12-30.

The Terraform query selects a literal AWS-shaped `igw-` ID or a direct
`aws_internet_gateway.<name>.id` reference in `gateway_id`. The Ansible query
selects the case-insensitive literal `igw` alias or a literal AWS-shaped
`igw-` ID in an individual route. Both report IPv4 and IPv6 default CIDRs
and report an unknown destination when it is missing, null, expression
valued or invalid. Terraform prefix-list destinations and conflicting
destination fields are unknown. Valid non-default CIDRs are not selected.
The Ansible query excludes `state: absent`, uses the module's `present`
default when omitted, and reports unresolved task state along with the route.
Literal IDs and Terraform references identify declared intent; the queries
do not validate a gateway's existence. Each finding identifies its own
resource or route index and line.

These are informational review signals for V-259864, **not** evidence of
direct application exposure, a CAP/VDSS bypass, or noncompliance. A route
can be unused or subject to other routing and controls; AWS documents that
an internet-gateway route may also have an associated firewall. The queries
do not establish route-table or subnet association, application identity,
ingress behavior, effective routing, packet inspection, deployment or
runtime behavior. The negative fixtures are out-of-scope route shapes, not
proof that CAP/VDSS traversal is satisfied.

Terraform gateway variables, module outputs, indexed or other complex
references, Ansible templated gateway IDs, and route-list expressions
cannot be identified as internet gateways and are **not reported**. This is
a coverage gap, not a pass. Terraform inline `aws_route_table` routes,
egress-only/NAT gateways, more-specific destinations and other cloud resources
are not evaluated. Ansible role/includes, task ordering, loops, inventory
and templates are not resolved. The bundled task helper can skip later plays,
handlers and other task locations; a short module name depends on target
collection resolution. Absent resources and unscanned IaC are not detected.
Missing or invalid required properties in fixtures are not deployable
configurations.

### AWS Inspector EC2 scan scope

The [Terraform AWS provider 6.75.0 Inspector enabler](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/inspector2_enabler.html.markdown)
declares the required `account_ids` and `resource_types` sets. The supported
scan types are `EC2`, `ECR`, `LAMBDA`, `LAMBDA_CODE` and `CODE_REPOSITORY`.
The [provider schema](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/internal/service/inspector2/enabler.go)
requires both sets to contain at least one item. The provider documentation
describes the organization administrator account requirement and also gives
an example for the calling account. This query does not require or inspect an
organization configuration. Version 6.75.0 was the latest stable provider
release observed on 2026-12-30.

For each declared enabler, the query reports when `EC2` is absent from a
fully literal supported scan-type list, or when either list is omitted,
null, empty, unsupported or contains expressions. A mixed list containing
literal `EC2` and an unresolved item reports `EC2` as declared and the list
as unknown; when no literal `EC2` is present and an item is unknown, the
EC2 status is unknown rather than absent. Account IDs are treated as
statically declared only when all entries are literal 12-digit strings;
this is a shape check, not identity or authorization verification. Expressions
such as the current caller identity remain unknown. No account IDs are
included in findings. Missing/empty required values and invalid literals in
fixtures are not deployable configurations.

The absence of EC2 in one enabler does **not** mean EC2 workloads exist,
require this particular scanner, or lack another scanner. The query cannot
determine DoD qualification, actual account/region coverage, successful or
continuous scanning, scan results, remediation data, CSSP communication, or
effective deployment. An EC2 declaration and an absence of findings are not
evidence of compliance. The query does not resolve variables, provider aliases,
other enablers or alternative scanners, and does not report an entirely
absent resource. It does not evaluate the organization-level auto-enable
resource.

The latest stable examined [`amazon.aws` 12.2.0](https://github.com/ansible-collections/amazon.aws/tree/12.2.0/plugins/modules)
and [`community.aws` 12.1.0](https://github.com/ansible-collections/community.aws/tree/12.1.0/plugins/modules)
module listings contain no dedicated Inspector enabler module. No Ansible
equivalent is provided for these collections; generic API tasks and other
collections are not evaluated.

### Google Cloud IDS alert scope

The [Terraform Google provider 8.12.0 resource](https://github.com/hashicorp/terraform-provider-google/blob/v8.12.0/website/docs/r/cloud_ids_endpoint.html.markdown)
requires `severity`, the minimum severity reported by the endpoint, with
values `INFORMATIONAL`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. Optional
`threat_exceptions` is a list of threat IDs excluded from generating alerts.
The [versioned provider schema](https://github.com/hashicorp/terraform-provider-google/blob/v8.12.0/google/services/cloudids/resource_cloud_ids_endpoint.go)
defines these types and requirements. Version 8.12.0 was the latest stable
release observed on 2026-12-30.

The query reports thresholds above `INFORMATIONAL`, omitted/null/unknown
severity, and nonempty exception lists. It also reports omitted/null
exceptions as `not declared`, without assuming a service default or
effective absence; an explicit empty list is `none declared`. An
expression-valued or unsupported list, empty or nonliteral item is `unknown`.
A list containing both literal IDs and unresolved items is `declared and
unknown`. Literal IDs are not validated against the service. Only a literal
`INFORMATIONAL` threshold with an explicit empty list produces no finding.
Missing required values and invalid fixture values are not deployable
configurations.

This query is a review signal associated with V-259867, not a required
severity threshold or prohibition on exceptions. It cannot determine whether
exceptions are approved, what traffic reaches the endpoint, whether alerts
are received, or whether another control provides detection or prevention.
Cloud IDS detection is not by itself prevention. The query cannot establish
protected scope, effective placement, CSSP connectivity, actual deployment
or operation, and does not resolve expressions, modules or provider aliases.
Absent endpoint declarations and unscanned IaC are not detected. A finding
or its absence does not establish SRG compliance.

The latest stable examined [`google.cloud` 1.16.0 module listing](https://github.com/ansible-collections/google.cloud/tree/v1.16.0/plugins/modules)
contains no dedicated Cloud IDS endpoint module; no Ansible equivalent is
provided for this collection. Generic API tasks and other collections are
not evaluated.

### OCI flow-log enabled state

The [OCI Terraform 10.1.0 resource](https://github.com/oracle/terraform-provider-oci/blob/v10.1.0/website/docs/r/logging_log.html.markdown)
and [Ansible collection 5.6.0 module](https://github.com/oracle/oci-ansible-collection/blob/v5.6.0/plugins/modules/oci_logging_log.py)
expose optional `is_enabled` and `configuration.source.service`. Oracle's
[Terraform example](https://github.com/oracle/terraform-provider-oci/blob/v10.1.0/examples/logging/log/log.tf)
uses `flowlogs` for the source service. These versions were the latest stable
provider tag and collection release observed on 2026-12-30.

The queries select only a literal `configuration.source.service = "flowlogs"`.
For selected resources/tasks, explicit false is reported as disabled; omitted,
null, expressions and unsupported enabled values are reported as unknown.
Terraform literal true is not reported by this predicate. Ansible accepts the
pinned KICS helper's literal boolean and `true`/`false`/`yes`/`no` forms;
an unknown `state` is reported even when `is_enabled` is true. Ansible tasks
with literal `state: absent` are not reported; omitted state defaults to
`present` in the module. Results include declared category, source resource,
and Ansible state as context, not as evidence of actual scope or runtime state.
Terraform findings point to resource lines and Ansible findings to module lines.

These are informational review observations, not violations or compliance
results. The guide does not prescribe per-subnet flow logs. Other monitoring
may exist, and even an enabled flow log does not establish monitoring,
protection, or coverage. These queries do not determine direction, flow-log
capture filters, source identity, actual deployment, effective state, log
delivery, alerting, or protected network scope. V-259868 (inbound) and
V-259869 (outbound) are separate review possibilities, not separate findings.
Absence of an `oci_logging_log` declaration is not detected.

Source service values hidden by variables, templates, dynamic blocks,
missing configuration, or unsupported parsed shapes cannot be identified as
flow logs and are **not reported**, to avoid selecting unrelated log sources.
This is a coverage gap, not a pass. Category and source-resource expressions
are shown only on findings and are not resolved or independently reviewed.
Ansible includes, roles, loops, inventory variables, conditions and task
ordering are not evaluated. As with the GCP query, the bundled task helper
may skip later plays, handlers and other task locations; a standalone file
containing only an unnamed task may not be parsed as Ansible. Short module
names depend on target collection resolution.

### AWS Network Firewall log types

The [AWS provider 6.75.0 documentation](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/networkfirewall_logging_configuration.html.markdown)
requires `logging_configuration.log_destination_config.log_type` and supports
`ALERT`, `FLOW`, and `TLS`. Each declared logging configuration is reviewed
independently. The query reports `ALERT` and `FLOW` separately as `declared`,
`not declared`, or `unknown`: known literal entries are declared; a type
not present among fully known entries is not declared; and missing, null,
unsupported values, expressions, missing required blocks, or dynamic
blocks make absent types unknown. The query also reports unresolved entries
even when both types are explicitly declared. An absent required block is
unknown, not proof of disabled logging or a valid Terraform configuration.

The two log types have different semantics. The
[AWS SDK version used by this provider](https://github.com/aws/aws-sdk-go-v2/blob/service/networkfirewall/v1.82.0/service/networkfirewall/types/types.go)
describes `ALERT` as stateful rule alerts and `FLOW` as traffic received by
the stateful engine. The query cannot infer traffic direction, routing,
firewall association, which traffic reaches that engine, configured rule
actions, effective destinations, log delivery, detection, or response. Both
V-259868 (inbound) and V-259869 (outbound) are separate review possibilities,
not separate findings or a claim that either control requires both log types.
Other monitoring may exist. Both types declared is not a compliance pass.
Firewalls lacking an `aws_networkfirewall_logging_configuration` resource,
including configurations in other repositories or generated files, are not
selected; this query does not resolve resource relationships. Terraform
expressions, provider aliases, dynamic blocks and provider versions other
than 6.75.0 are not evaluated.

The [community.aws 12.1.0 `networkfirewall` module](https://github.com/ansible-collections/community.aws/blob/12.1.0/plugins/modules/networkfirewall.py)
does not expose these logging settings; no corresponding Ansible query is
provided. The provider and collection were the latest stable releases
observed on 2026-12-30.

### AWS Network Firewall stateless default actions

The [Terraform AWS provider 6.75.0 policy](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/networkfirewall_firewall_policy.html.markdown)
requires `firewall_policy.stateless_default_actions` and
`firewall_policy.stateless_fragment_default_actions`. The
[community.aws 12.1.0 module](https://github.com/ansible-collections/community.aws/blob/12.1.0/plugins/modules/networkfirewall_policy.py)
exposes those two fields at task level. AWS documents that the defaults apply
to packets that do not match a stateless rule: `aws:pass` permits them without
stateful inspection, `aws:drop` blocks them, and `aws:forward_to_sfe`
forwards them to the stateful engine. The
[AWS SDK documentation](https://github.com/aws/aws-sdk-go-v2/blob/service/networkfirewall/v1.82.0/service/networkfirewall/types/types.go)
clarifies that the fragment default concerns unmatched **UDP** fragments;
other protocol fragments are silently dropped. The versions were the latest
stable releases observed on 2026-12-30.

The two queries report each default separately. A list containing exactly one
literal standard action is classified as that action; compatible literal
custom action names may also be present. Either explicit `aws:pass` produces
an informational review signal. Missing, null, expression/template-valued,
non-list, non-string, empty, conflicting or standard-action-free values are
unknown, not treated as a safe default. A dynamic Terraform `firewall_policy`
block is separately marked unresolved even if a static block is present.
The queries do not verify custom action definitions or policy validity.
No finding is emitted for defaults that are both known `aws:drop` or
`aws:forward_to_sfe`, in any combination; this does not establish compliance.
Ansible `state: absent` is not reported, and an unresolved state is reported.
The module defaults both actions to forwarding **when creating** a policy,
but an omitted field does not establish the action on an existing policy, so
omitted fields are reported as unknown rather than assuming creation.

The default-action queries observe only the default actions, not stateless rules that match
traffic, policy attachment, topology, effective state, active stateful rules,
other monitoring/IDPS controls, or CSSP connectivity. Passing unmatched
traffic does not by itself establish an SRG violation or that it reaches a
protected application. The SRG does not prescribe these AWS action values.
Terraform expressions and Ansible task sequencing, `when`, loops, inventory,
includes and roles are not evaluated. As with the GCP and OCI Ansible
queries, the pinned task helper may skip later plays, handlers or other
task locations; standalone unnamed tasks may not be parsed. Short names
depend on collection resolution. Findings point to resource or module lines.

### AWS Network Firewall stateless matching-rule actions

The [Terraform AWS provider 6.75.0 rule group](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/networkfirewall_rule_group.html.markdown)
exposes `rule_group.rules_source.stateless_rules_and_custom_actions.stateless_rule`
and each rule's required `rule_definition.actions`. The
[AWS SDK documentation](https://github.com/aws/aws-sdk-go-v2/blob/service/networkfirewall/v1.82.0/service/networkfirewall/types/types.go)
states that `aws:pass` permits matching packets without further inspection,
`aws:drop` blocks them, and `aws:forward_to_sfe` forwards them to the
stateful engine. This is separate from the preceding default-action query:
matching stateless rules can determine an action before defaults apply.

The query reports each static rule whose single identifiable standard action
is `aws:pass`, or whose action is missing, null, templated/expression-valued,
non-list, invalid, conflicting, or otherwise unresolved. Known `aws:drop`
and `aws:forward_to_sfe` alone or with literal custom-action names are not
reported; custom-action definitions and policy validity are not checked.
Findings identify the individual parsed rule, its declared priority, and its
line. Missing, malformed or dynamic nested rule configuration produces a
separate group-level unknown at the resource line, including when some static
rules are also present. A dynamic rule definition can therefore produce both
rule-level and group-level unknowns.

The query selects literal `type = "STATELESS"` or a literal stateless source
block with an unresolved type; the latter also produces a group-type unknown.
Groups with unknown type and no literal stateless source cannot be identified
without potentially selecting unrelated stateful groups and are **not
reported**. Explicit `STATEFUL` groups are not selected. Unknown or dynamic
rule group contents are not evaluated. This is a coverage gap, not a pass.
The query does not evaluate match criteria or rule ordering, validate the
declared priority, resolve group attachment or routing, or determine whether
any traffic reaches the rule or other IDPS controls protect it. A pass signal
is a review observation, not an SRG violation or compliance determination.

The [community.aws 12.1.0 `networkfirewall_rule_group` module](https://github.com/ansible-collections/community.aws/blob/12.1.0/plugins/modules/networkfirewall_rule_group.py)
explicitly supports only stateful groups; no stateless Ansible query is
provided for this module. The provider and collection were the latest stable
releases observed on 2026-12-30.

### AWS ALB client authentication and revocation-source review

The [Terraform AWS provider 6.75.0 listener schema](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/lb_listener.html.markdown)
accepts an optional `mutual_authentication` block with `mode` of `off`,
`passthrough`, or `verify`; `verify` requires `trust_store_arn`. In
[AWS's documented passthrough mode](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/mutual-authentication.html),
the ALB sends the client certificate chain to its target without verifying
it, and the target should perform verification. Version 6.75.0 was the latest
stable provider release observed on 2026-12-30.

The query reports **every selected listener** with a declared or dynamic
mutual-authentication block, including `verify`: the configuration alone
cannot establish that a DoD-approved OCSP responder or CRL is in use. The
finding shows mode, trust-store declaration and configuration status;
nonempty literal trust-store strings are described as declared, not validated.
Expression, missing, null, empty, unsupported and repeated shapes are
reported as unknown or not declared. A dynamic block makes the
configuration unknown even when a static block supplies displayed values.
A literal `off` or `passthrough` block does not prove that the target lacks
client-certificate validation. The negative fixtures are unrelated or
unselected resources, **not** a compliant PKI example: no selected listener
can be established compliant by this query alone.

An absent block is not selected, because the query does not determine
listener applicability, load-balancer type or effective state; this is a
coverage gap, not evidence that client authentication is off or compliant.
The query does not resolve expressions, aliases or modules, examine trust
store revocation files, determine their approval or association, identify
user roles, verify CAC/PKI enforcement, or establish runtime behavior.
Other authentication or revocation controls may apply.

The examined [`amazon.aws` 12.2.0 `elb_application_lb` module](https://github.com/ansible-collections/amazon.aws/blob/12.2.0/plugins/modules/elb_application_lb.py)
does not expose mutual-authentication listener fields. No Ansible equivalent
is provided for this module.

The separate revocation-source query reports **every declared**
[`aws_lb_trust_store_revocation`](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/internal/service/elbv2/trust_store_revocation.go)
resource. It reports whether the required `trust_store_arn`,
`revocations_s3_bucket`, and `revocations_s3_key` are nonempty literals,
missing/null, or unknown. A nonempty literal is merely `declared`, not
validated. The optional `revocations_s3_object_version` is reported as
`latest (default)` when omitted/null, `declared` for a nonempty literal, or
unknown for expressions and unsupported values. Interpolation and empty
strings are unknown. Values themselves are not repeated in findings. The
provider invokes `AddTrustStoreRevocations` with the S3 location and optional
object version; the [AWS API](https://docs.aws.amazon.com/cli/latest/reference/elbv2/add-trust-store-revocations.html)
describes a revocation file and CRL type. The provider documentation calls
the S3 fields a CA bundle, so the implementation and AWS API clarify the
operation rather than establishing file contents.

These are source-location review signals, **not** tests of CRL content,
freshness, DoD approval, trust-store/listener association or successful
runtime revocation checking. They complement the listener query and do not
join resources or assume an undeclared association is absent. An unrelated
resource is a negative fixture, not a compliant PKI example. No dedicated
trust-store revocation module was found in the examined `amazon.aws` 12.2.0
or `community.aws` 12.1.0 collection trees; generic API calls and other
collections are not interpreted. Versions were the latest stable releases
observed on 2026-12-30.

### AWS ALB client-certificate expiry

The [Terraform AWS provider 6.75.0 listener](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/lb_listener.html.markdown)
accepts a `mutual_authentication` block with `mode` of `off`, `passthrough`,
or `verify`. For `verify`, `ignore_client_certificate_expiry` defaults to
`false`; it is invalid in the other modes. The
[provider implementation](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/internal/service/elbv2/listener.go)
passes that boolean to AWS for verify mode. Version 6.75.0 was the latest
stable provider release observed on 2026-12-30.

The query reports a declared verify-mode listener with this option set to
`true` or to an unresolved or unsupported value. Missing or null expiry in
verify mode is treated as the documented `false` default. A missing, null,
expression-valued or unsupported mode, a dynamic mutual-authentication block,
an unsupported/repeated block shape, or an expiry attribute in another mode
is reported as unknown. If a static and dynamic block coexist, displayed
values come from the static block but the configuration is unknown. A listener
without a mutual-authentication declaration, and a literal `off` or
`passthrough` block without an expiry option, are not selected. Unrelated
resource types and dynamic blocks are not selected.

This is an informational time-validity observation related to the discussion
of V-259870, **not** a finding that its revocation requirement is violated.
The query cannot determine whether user or machine credentials are in scope,
whether another component validates certificates, the trust-store contents or
revocation sources, session behavior, attachment, or deployed state. Neither
no finding nor an enabled expiry check establishes path validation or
revocation checking. It does not evaluate listener protocol or resolve
expressions, modules, or provider aliases.

The latest stable examined [`amazon.aws` 12.2.0 `elb_application_lb` module](https://github.com/ansible-collections/amazon.aws/blob/12.2.0/plugins/modules/elb_application_lb.py)
does not expose mutual-authentication fields in its listener argument
specification. No Ansible query is provided for that module.

### AWS Network Firewall server-certificate revocation

The [Terraform AWS provider 6.75.0 resource](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/networkfirewall_tls_inspection_configuration.html.markdown)
exposes `tls_inspection_configuration.server_certificate_configuration`,
`certificate_authority_arn`, and optional
`check_certificate_revocation_status.revoked_status_action` and
`unknown_status_action`. AWS uses the CA for **outbound** TLS inspection and
requires it to check server-certificate revocation. The
[AWS SDK documentation](https://github.com/aws/aws-sdk-go-v2/blob/service/networkfirewall/v1.82.0/service/networkfirewall/types/types.go)
defines `PASS` as allowing the connection to continue when the corresponding
revocation status is observed, and `DROP` and `REJECT` as closing it.
Unknown status can include inability to contact the certificate's OCSP or CRL
endpoint.

The query reports explicit `PASS` for either action, omitted/null/expression
or unsupported actions, unresolved CA values, and missing, unsupported or
dynamic configuration. Each finding separately displays CA presence, the two
declared actions, and whether the nested configuration is statically
represented. An omitted action is shown as `not declared`, **not** assigned a
service default. A dynamic revocation block without a static block yields
unknown actions; if both blocks appear, the displayed actions are from the
static block and the configuration is unknown. A literal nonempty CA string
is described as declared, not validated. Explicit inbound-only
`server_certificate` blocks without a CA or revocation check are not selected.
Configurations whose direction cannot be established are reported as unknown;
absence of the entire resource is not detected.

This is an informational review signal for a possible aspect of V-259870, not a
control violation or compliance result. It checks outbound **server**
certificates, not necessarily credentials used to authenticate mission users
or machines. The query cannot establish applicability, attachment, effective
scope or runtime operation, validate a certificate chain, or show that OCSP
or CRL endpoints are DoD-approved. It therefore does not map to V-259871.
The query does not evaluate scope criteria, other validation mechanisms,
provider aliases with different schemas, or expressions.

The provider's 6.75.0 schema accepts the singular
`server_certificate_configuration` block with at most one instance; one
provider documentation example instead uses a plural spelling. The query
treats unsupported plural or repeated shapes as unknown, not as evidence
that they are valid. No dedicated TLS-inspection configuration module was
found in `community.aws` 12.1.0; no Ansible equivalent is implemented.
These versions were the latest stable releases observed on 2026-12-30.

### Azure IDPS mode

The [AzureRM 5.16.0 resource documentation](https://github.com/hashicorp/terraform-provider-azurerm/blob/v5.16.0/website/docs/r/firewall_policy.html.markdown)
documents optional `intrusion_detection` and `mode` (`Off`, `Alert`, `Deny`),
optional `base_policy_id`, and `sku` defaulting to `Standard`. The query
reports literal `Off` and `Alert` as declared settings and missing or null
mode, expressions, and dynamic blocks as unknown. Literal `Deny` is not
reported by this mode predicate; it is **not** a compliance result. Findings
show the declared parent policy ID and SKU, using `not declared` for an
omitted parent and the documented `Standard` default for an omitted SKU.
Expressions are displayed, not evaluated. Findings point to the resource line.

The separate exception query reports any static `traffic_bypass`, any static
`signature_overrides.state` of `Off` or `Alert`, and unresolved exception
settings. It treats missing, null, invalid and expression-valued override
states, unsupported block shapes and dynamic IDPS or exception blocks as
unknown. A static `Deny` override alone and an absent exception block are not
reported by this query. A missing `intrusion_detection` block is not reported
by the exception query; the mode query separately reports the missing mode as
unknown. The exception result aggregates observations per policy and includes
the declared parent ID, without resolving it. Neither query determines whether
an exception is approved or whether it creates a control violation.

Parent policy inheritance can affect the effective mode: Azure documents
the [stricter parent/child mode](https://learn.microsoft.com/en-us/python/api/azure-mgmt-network/azure.mgmt.network.models.firewallpolicyintrusiondetection?view=azure-python).
Neither query resolves inheritance or attachments, verifies Premium IDPS
capability, determines protected traffic, or verifies operational IDPS, CSSP connectivity or other
IDPS products. The exception query does not evaluate bypass addresses, ports,
protocols, signature identities, inherited exceptions or policy approval.
Even a declared `Deny` can have exceptions and does not prove coverage.
Unknown parent, SKU, or attachment values are not separately reported when
neither predicate matches; review those gaps independently. Both Azure
queries may report the same resource when they observe different concerns.

The [azure.azcollection 4.4.0 `azure_rm_firewallpolicy` module](https://github.com/ansible-collections/azure/blob/v4.4.0/plugins/modules/azure_rm_firewallpolicy.py)
does not expose this intrusion detection block. Its threat intelligence
setting is distinct, so there is no corresponding Ansible query. Versions
are the latest releases observed during this batch, not a guarantee of
support for other releases.

### Google firewall logging

* Terraform observes `google_compute_firewall.log_config`, deprecated
  `enable_logging`, `direction` and `disabled`. A static `log_config` block
  or literal `enable_logging = true` is not reported. Literal false without
  a logging block is reported as explicitly disabled. Omission, null,
  expressions, conflicting settings and dynamic `log_config` are reported as
  **unknown**, never as a pass. A literal `disabled = true` rule is not
  active and is not reported. Unknown `disabled` is displayed in the finding;
  it does not prove that the rule will be active.
* Ansible observes `log_config.enable`, `direction`, `disabled`, and `state`
  on the two named module forms. Literal false is reported; literal true is
  not. Missing, null, templated or unsupported values are **unknown**. A
  literal absent state or disabled rule is not reported. Other state or
  disabled expressions are not resolved and do not establish applicability.
* Findings point to the Terraform resource declaration or Ansible module line.
  The result says whether the observed logging setting is disabled or unknown
  and includes direction and state context. KICS `INFO` is used because this
  is a review observation, not a control violation.
* Neither query identifies a CAP/VDSS, enterprise resources, a specific mission
  network, impact level, approved policy, effective configuration, routing,
  task execution, other monitoring systems, alerts, or runtime traffic. The
  operator must determine whether the scanned resource is applicable.
* Terraform expressions are not evaluated. Modules whose internal resource
  files are not included in the scan, generated files, provider aliases with
  different schemas, and unresolved dynamic constructs remain coverage gaps.
  A logged setting is not a pass for the surrounding network.
* Ansible `when`, loops, inventory variables, roles/includes, execution order,
  and changes made outside the scanned task are not evaluated. KICS v2.2.3's
  bundled `ansible` task helper selects the first play's `tasks` when it sees
  playbook-form input; later plays, `handlers`, and other task locations may
  not be scanned by this query. Standalone task files and the documented
  helper's nested blocks are the supported input forms. Short module names
  depend on the target's collection resolution; prefer the FQCN.
  An unnamed task inside a play is tested, but a standalone file containing
  only an unnamed task was not recognized as Ansible by the pinned parser.
* The KICS parser cannot establish whether a missing/unknown value is safe.
  Missing and unknown findings are review-needed, not definite violations.
  A scan can produce no finding because of unsupported syntax, unavailable
  source files, an unrelated resource type, or a parser/query error. Always
  inspect scan errors and coverage.

## Test and run

Run the isolated, offline container tests from the repository root:

```sh
python3 tests/test_firewall_logging.py
python3 tests/test_gcp_cloud_ids_alert_scope.py
python3 tests/test_azure_idps.py
python3 tests/test_azure_idps_exceptions.py
python3 tests/test_aws_network_firewall_logging.py
python3 tests/test_aws_stateless_defaults.py
python3 tests/test_aws_stateless_rules.py
python3 tests/test_aws_tls_revocation.py
python3 tests/test_aws_alb_client_certificate_expiry.py
python3 tests/test_aws_alb_client_authentication.py
python3 tests/test_aws_inspector_ec2_scan_scope.py
python3 tests/test_aws_internet_gateway_routes.py
python3 tests/test_crosscloud_default_routes.py
python3 tests/test_aws_all_protocol_ingress.py
python3 tests/test_aws_boundary_protocols.py
python3 tests/test_oci_flow_logs.py
```

The scripts use the standard Linux AMD64 KICS v2.2.3 image pinned by digest in
the scripts and the [implementation plan](implementation-plan.md). They scan
Terraform and Ansible separately, using read-only query mounts and temporary
report directories. They check query ID, severity, scan/parser/query errors,
parsed-file count, exact finding count, filename, line and message. Fixtures
cover explicit bad/good, missing, null, expressions, dynamic Terraform
logging, unknown active state, ingress/egress, absent/disabled resources,
unrelated resources, and Ansible module aliases.

On 2026-12-30 the test passed: Terraform parsed 10 files and produced 7
expected review findings; Ansible parsed 13 files and produced 11 expected
review findings. This includes two separately attributed unnamed tasks in one
play. The expected positives and review-needed unknowns are counted together;
they are distinguished in each finding's message.

The Azure Terraform test separately parsed 11 files and produced 9 expected
review findings. It covers literal `Off`, `Alert`, and `Deny`, missing and
null mode, expressions, dynamic configuration, literal and unknown parent
IDs, multiple resources, and unrelated resources. It asserts exact query ID,
severity, counts, messages and line attribution, plus scan/query failures.
The separate Azure exception test parsed 15 files and produced 13 review
findings, including multiple resources, explicit bypass, Off/Alert/Deny
signature states, missing/null/unsupported/expression states, and dynamic
IDPS and exception blocks. It also checks that both Azure queries load when
scanning with the full Terraform query tree. An invalid-state fixture
exercises unsupported input, not a deployable configuration.

The AWS Terraform test separately parsed 15 files and produced 14 expected
review findings, including two attributed resources in one file. It covers
individual and combined log types, omitted required blocks, null, expressions,
dynamic blocks, known types alongside unknown types, and an unrelated resource.
It asserts exact ID, severity, counts, messages, file/line attribution and
scan/query failures. Fixtures with omitted required blocks exercise incomplete
input, not deployable configurations.

The OCI tests separately parsed 10 Terraform files / 7 review findings and
12 Ansible files / 9 review findings. They cover false and true, missing,
null, expressions, unsupported values, unknown Ansible state, absent tasks,
the Ansible short alias, unrelated resources and multiple attributed
resources/tasks. The tests also confirm that unknown or dynamic source
services are not selected; those are explicitly unsupported coverage gaps.
The unsupported-value fixture does not claim a deployable configuration.

The AWS stateless-default tests separately parsed 16 Terraform files / 13
review findings and 16 Ansible files / 12 review findings. Fixtures cover
both default fields, pass/drop/forward, custom actions, missing/null,
expressions, invalid/conflicting actions, dynamic policy blocks, absent or
unknown Ansible state, unrelated resources and multiple attributed items.
Fixtures with missing required or conflicting values exercise incomplete or
invalid input, not deployable configurations.

The AWS matching-rule test parsed 20 Terraform files and produced 20 review
findings. It covers pass/drop/forward, custom actions, missing/null,
expression and conflicting actions, dynamic and missing rule configuration,
unresolved group type, unrelated stateful groups, multiple rules and multiple
groups. It asserts the exact search key, file, line, message, count, query ID
and engine errors. Fixtures with omitted required or conflicting values
exercise incomplete or invalid input, not deployable configurations.

The AWS revocation test parsed 20 Terraform files and produced 17 review
findings. It covers both action fields, `PASS`/`DROP`/`REJECT`, missing/null
and expression values, unresolved CA, dynamic and unsupported shapes,
inbound-only and unrelated resources, and multiple-resource attribution. It
asserts exact messages, search keys, filenames, lines and counts, verifies
scan errors, and checks discovery with the full Terraform query tree. Invalid
or incomplete fixtures do not represent deployable configurations.

The AWS ALB expiry test parsed 18 Terraform files and produced 13 review
findings. It covers explicit true/false, omitted/null default, expression and
unsupported expiry values, missing/null/expression modes, dynamic and
repeated blocks, off/passthrough, unrelated resources and multiple listener
attribution. It checks exact messages, search keys, filenames, lines and
counts, scan errors and full-tree discovery. Invalid or incomplete fixtures
do not represent deployable configurations.

The AWS ALB client-authentication test parsed 19 Terraform files and produced
18 review findings. It covers off, passthrough, verify, expression-valued,
missing, null and unsupported settings, dynamic and repeated blocks,
unrelated resources and multiple listener attribution. It checks exact
messages, search keys, filenames, lines and counts, scan errors and
full-tree discovery. Verify mode intentionally remains a finding because
revocation-source approval is unknown.

The Google Cloud IDS test parsed 14 Terraform files and produced 14 review
findings. It covers each threshold, explicit/empty/missing/null and
expression-valued exceptions, mixed literal and unknown list items,
unsupported values, unrelated resources and multiple attributed endpoints.
It checks exact messages, search keys, filenames, lines and counts, scan
errors and full-tree discovery.

The AWS Inspector test parsed 18 Terraform files and produced 16 review
findings. It covers explicit EC2 and non-EC2 types, omitted/null/empty
required lists, unknown and unsupported list values, mixed literal and
unknown entries, unrelated resources and multiple enablers. It checks exact
messages, search keys, filenames, lines and counts, scan errors and full-tree
discovery.

The AWS internet-gateway route tests separately parsed 14 Terraform files /
13 review findings and 14 Ansible files / 13 review findings. They cover
IPv4/IPv6 defaults, expanded IPv6 notation, specific routes, recognized and
unrecognized targets, missing/null/expression/invalid destinations, Terraform
conflicting destinations, Ansible absent and unknown state, and attribution
of multiple routes and identically named tasks. They assert query IDs, exact
messages, search keys, filenames, lines and counts, scan errors and
full-tree discovery.

The cross-cloud default-route tests passed in the pinned KICS container.
They parsed 3 Terraform and 3 Ansible fixture files per provider and produced
Azure 5/5, Google 4/4 and OCI 6/5 review findings, respectively. They verify
literal default routes, other destinations/targets, missing and unresolved
values, Ansible absent tasks, counts, attribution, query errors and full-tree
query discovery.

The AWS all-protocol ingress tests separately parsed 11 Terraform files /
9 review findings and 16 Ansible files / 13 review findings. They cover
all-protocol aliases, explicit other/default protocols, missing/null and
expression values, invalid Terraform port combinations, unresolved Ansible
rule lists, absent/unknown task state and multiple attributed rules. They
assert query IDs, exact messages, search keys, filenames, lines and counts,
scan errors and full-tree discovery.

The AWS boundary protocol tests separately parsed 11 Terraform files / 10
review findings and 18 Ansible files / 19 review findings. They cover
both directions, all-protocol aliases, explicit other/default protocols,
missing/null/expression values, conflicting egress aliases, unresolved lists,
absent/unknown state and multiple attributed items and identically named
tasks. They assert query IDs, exact messages, search keys, filenames, lines
and counts, scan errors and full-tree discovery.

Do not treat a successful test run as a Cloud SRG assessment. The fixture
assertions check query behavior only. Results from other scanning tools must
remain independent and unsuppressed.

## Remaining work

All nine controls have at least one provisional query mapping, but each is
only partially observed by the rules above; effective protection, boundary
applicability and continuous monitoring are unverified. A mapping does not
mean that every possible provider representation is covered.
AWS, OCI, Azure and Google coverage is limited to the specific representations
above. Add narrow checks in later batches only after verifying exact
provider/collection schemas and versions, documented defaults, actual KICS
payloads, and target-IaC relationships; do not infer enterprise resources or
network topology.

For V-259871, the separate listener and trust-store revocation-source queries
do not establish the file's contents or DoD approval, the effective listener
association, or authentication and session behavior. Absence of an
association in scanned IaC is not proof that none exists.
