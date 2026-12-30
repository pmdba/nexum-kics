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

## Mapping

| KICS UUID | Representation and version | Observation | Source controls |
|---|---|---|---|
| `42ba38a3-0a52-4ede-9f86-f3e3e760e949` | Terraform `hashicorp/google` 8.12.0, `google_compute_firewall` | Declared VPC firewall rule logging is explicitly disabled, omitted, or unresolved. | V-259868 for ingress; V-259869 for egress. |
| `6ca4dba2-7c6b-46c5-b49d-d20e3460e4bf` | Ansible `google.cloud` 1.16.0, `google.cloud.gcp_compute_firewall` or `gcp_compute_firewall` | Declared VPC firewall task logging is explicitly disabled, omitted, or unresolved. | V-259868 for ingress; V-259869 for egress. |
| `2b81fcb8-c59a-4ebd-a350-82e5fb5c5aa4` | Terraform `hashicorp/azurerm` 5.16.0, `azurerm_firewall_policy` | `intrusion_detection.mode` is `Off`, `Alert`, omitted, null, dynamic, or unresolved. | V-259867; informational review only. |
| `36b6352a-615f-4229-8815-40a2192ea633` | Terraform `hashicorp/azurerm` 5.16.0, `azurerm_firewall_policy` | `intrusion_detection.traffic_bypass` is declared, a signature override has `Off` or `Alert` state, or exceptions are unresolved. | V-259867; informational review only. |
| `c641571b-9cb2-4686-b3d2-9d72d0e86b66` | Terraform `hashicorp/aws` 6.75.0, `aws_networkfirewall_firewall_policy` | Stateless packet or fragment default passes traffic, or action/configuration is unresolved. | V-259867; informational review only. |
| `50c94d67-8991-45ed-94ce-edb45bb77a3b` | Ansible `community.aws` 12.1.0, `community.aws.networkfirewall_policy` or `networkfirewall_policy` | Stateless packet or fragment default passes traffic, or action/task state is unresolved. | V-259867; informational review only. |
| `1c155001-eb9b-4633-81bc-6bd410b4cad2` | Terraform `hashicorp/aws` 6.75.0, `aws_networkfirewall_rule_group` | Stateless matching-rule action passes traffic or is unresolved; missing/dynamic rule configuration is unresolved. | V-259867; informational review only. |
| `8fe260ad-12dc-4e72-b9b7-ebbc41c9f169` | Terraform `hashicorp/aws` 6.75.0, `aws_networkfirewall_tls_inspection_configuration` | Outbound server-certificate revoked or unknown-status action is `PASS`, omitted, or unresolved; or applicable configuration is unresolved. | V-259870; applicability unverified, informational review only. |
| `9331dcdb-1610-4470-8d9d-4acf2b388871` | Terraform `hashicorp/aws` 6.75.0, `aws_lb_listener` | Declared mutual authentication ignores client-certificate expiry, or its mode, expiry setting or block is unresolved. | V-259870; time-validity context only, applicability and revocation unverified. |
| `084f38a8-9257-40b6-9618-1565a44f60b4` | Terraform `hashicorp/aws` 6.75.0, `aws_networkfirewall_logging_configuration` | `ALERT` or `FLOW` logging is not declared, or log configuration is unresolved. | V-259868 and V-259869, independently; direction is not determined. |
| `b06ce406-b386-4330-9f6a-c4377c468ce7` | Terraform `oracle/oci` 10.1.0, `oci_logging_log` | For a literal `flowlogs` source, `is_enabled` is false, missing, or unresolved. | V-259868 and V-259869, independently; direction is not determined. |
| `cbf8d8b6-11e6-433e-af46-14044e5c22c3` | Ansible `oracle.oci` 5.6.0, `oracle.oci.oci_logging_log` or `oci_logging_log` | For a literal `flowlogs` source, `is_enabled` is false, missing, or unresolved, or task state is unresolved. | V-259868 and V-259869, independently; direction is not determined. |

For the Google queries, the finding's `direction` identifies the relevant control: `INGRESS` maps to
V-259868 and `EGRESS` to V-259869. Both representations document `INGRESS` as
the default. If direction is an expression or otherwise unresolved, neither
control can be selected definitively; review both possibilities. These are
separate control requirements even when both use the same query. There is no
claim that the source requires every firewall rule to log.

Source controls:

* **V-259867 / SRG-NET-000383-CLD-000105**: configure an IDPS protecting DoD
  VMs, services and applications. The source check requires review of the
  SLA and architecture, monitor placement, and an encrypted connection to
  the CSSP; a firewall policy does not establish those conditions.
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

Provider documentation:
[Terraform 8.12.0](https://github.com/hashicorp/terraform-provider-google/blob/v8.12.0/website/docs/r/compute_firewall.html.markdown),
[Ansible module source v1.16.0](https://github.com/ansible-collections/google.cloud/blob/v1.16.0/plugins/modules/gcp_compute_firewall.py),
and [Google's logging behavior](https://docs.cloud.google.com/firewall/docs/manage-vpc-firewall-rules-logging).
These versions were the latest GitHub releases observed on 2026-12-30; later
versions are not implicitly supported. No provider, collection, or cloud
resources are installed, authenticated to, or deployed by the tests.

## Predicate and limitations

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
python3 tests/test_azure_idps.py
python3 tests/test_azure_idps_exceptions.py
python3 tests/test_aws_network_firewall_logging.py
python3 tests/test_aws_stateless_defaults.py
python3 tests/test_aws_stateless_rules.py
python3 tests/test_aws_tls_revocation.py
python3 tests/test_aws_alb_client_certificate_expiry.py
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

Do not treat a successful test run as a Cloud SRG assessment. The fixture
assertions check query behavior only. Results from other scanning tools must
remain independent and unsuppressed.

## Remaining work

V-259863, V-259864, V-259865, V-259866 and V-259871 have no query
mapping. V-259867, V-259868, V-259869 and V-259870 are only partially observed by the
rules above; effective protection and continuous monitoring are unverified.
AWS, OCI, Azure and Google coverage is limited to the specific representations
above. Add narrow checks in later batches only after verifying exact
provider/collection schemas and versions, documented defaults, actual KICS
payloads, and target-IaC relationships; do not infer enterprise resources or
network topology.

For V-259871, the AWS provider's
[`aws_lb_trust_store_revocation`](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/internal/service/elbv2/trust_store_revocation.go)
identifies an S3 revocation file and trust-store ARN, and an
[`aws_lb_listener`](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/website/docs/r/lb_listener.html.markdown)
can use a trust store for client certificate verification. These declarations
do not establish the file's contents or DoD approval, the effective listener
association, or the authentication and session behavior. No query for this
candidate has been implemented; in particular, absence of an association in
the scanned IaC is not proof that none exists.
