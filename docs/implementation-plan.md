# Implementation plan

## Red Hat Enterprise Linux 9 STIG V2R10

The official Cyber Exchange archive
`https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_RHEL_9_V2R10_STIG.zip`
was downloaded on 2026-12-30. Its SHA-256 is
`a9a212444ac39060c6d6ecd3d8113c4e51ce4094ce50f760aaec792945c3d111`; its
embedded `U_RHEL_9_STIG_V2R10_Manual-xccdf.xml` SHA-256 is
`3fcb716d5ca2bf539460b7baca42c1a6a65e1faff619737b1e88ffb25db87541`.
The XCCDF status date is 2026-09-29, and the archive release label is
Release 10, Benchmark Date 30 Sep 2026. All 445 rule IDs, versions, severities,
titles, descriptions, checks, fixes and exact Rule XPaths are reconciled to
the official archive in the guide-specific source inventory. The archive URL,
retrieval date and archive/XCCDF hashes are retained in
[`source-manifest.json`](source-manifest.json); no mirror was needed.

Twelve Ansible INFO review queries are implemented for 123 distinct controls:
service/file/configuration declarations (V-257779, V-257781, V-257782, V-257783, V-257785, V-257786, V-257818, V-257936, V-257944,
V-258036, V-258039), package-update intent for V-257778, boot-argument
declarations for V-257792–V-257796, 30 package declarations, and 33
`ansible.posix.sysctl`
declarations (V-257797–V-257803, V-257809–V-257811, V-257816, V-257942,
V-257957–V-257977), plus 19 SSH directives (V-257981–V-257986,
V-257992–V-257996, V-258003–V-258009, V-258011), and 14 account-policy
settings (V-258041, V-258054–V-258057, V-258060, V-258070, V-258102–V-258104,
V-258107, V-258109, V-258111, V-258112), plus partial SSH file-metadata
reviews for V-257997, V-257998, V-258000 and V-258001 and a partial
systemd-manager directive review for V-257784, plus five kernel-module
controls V-257804–V-257808. Service/file, package, SSH,
account-policy and systemd-manager core schemas are sourced to stable
`ansible-core` 2.20.12; sysctl is sourced to `ansible.posix` 2.2.2 and its
versioned upstream module source; the systemd-manager review also verifies
`community.general.ini_file` 14.1.0 against its official documentation and
versioned upstream source tag (retrieved 2026-12-30). Exact control-to-query
mappings, source values, defaults, alias/missing/null/template handling,
fixture coverage and limitations are recorded per control in
[`rhel-9-stig-mapping.csv`](rhel-9-stig-mapping.csv).

V-257778's query `e0f3dd32-ca09-4bca-8fdc-878121521579` reviews
RHEL-guarded `ansible.builtin.dnf`, the documented `yum` redirect, `dnf5`,
and generic `package` declarations. Versioned ansible-core 2.20.12 schemas
for all four surfaces were retrieved 2026-12-31. The DNF/DNF5 schemas document
`name` alias `pkglist`, default `[]`; state default `None` and effective
`present` unless autoremove is true; `security=false`; and
`download_only=false`. A wildcard `name: '*'` with `state: latest` invokes
`dnf -y update`, while `security=true` filters to updates marked security
related only when state is latest. The yum page redirects to DNF. DNF5
documents RHEL as a supported platform. Generic `package` requires name and
state, defaults `use` to `auto`, and supports `latest` only when the selected
backend does. The query reports declarations, not available or installed
updates. Unknown state is selected only when a literal wildcard target
establishes broad-update relevance; unknown target values remain unknown when
state is literally latest, and simultaneous unknown state/target is left
unselected rather than guessed. Errata comparison, `dnf history`, install
success, IAVA exceptions and organizational update frequency require runtime
or external evidence. Exact URLs, defaults, fixtures and per-field handling
are recorded in the mapping ledger.

V-257779 has a guarded `/etc/issue` INFO review for seven ansible-core file
modules and tested `lineinfile`, `blockinfile`, and `replace` path aliases. It
counts five short phrase markers from the official check text without
asserting that the notice is exact or effective. The official check
and fix differ in whitespace around `interests--not` / `interests -- not`;
the query preserves this unresolved source discrepancy and requires manual
review of approved notice text.

V-257781 has a guarded `ansible.builtin.file` review for the explicit
`/etc/systemd/system/default.target` path, including `path`/`dest`/`name`
aliases and declared symlink source/state. The source allows a graphical
target when ISSO-approved; the query does not make an approval or boot-state
determination. The versioned ansible-core 2.20 file schema and official
systemd FAQ source were retrieved 2026-12-31.

V-257792–V-257796 have separate source-control mappings in query
`b18cff52-4740-4993-bfd1-914d0f6dc44e` for `vsyscall=none`,
`page_poison=1`, `init_on_free=1`, `pti=on`, and `audit=1`. The INFO query
reviews exact `/etc/default/grub` declarations from supported literal file
writers and guarded task-level `include_role`/`import_role` calls to
`redhat.rhel_system_roles.bootloader` or the explicit upstream role name.
Official ansible-core 2.20.12 schemas were retrieved 2026-12-31. Red Hat RHEL 9
role documentation, upstream bootloader role tag 2.3.0 (released 2026-11-23),
and RHEL package advisory RHEA-2026:97602 are recorded separately in the
mapping ledger; the package version `2.4.2-0.1.el9` is not equated with the
upstream role tag. The upstream role documents `bootloader_settings=[]`,
`kernel` selectors `ALL`/`DEFAULT`/specific, and option `state=present` by
default; null `value` is invalid. KICS exposes nested task variables but loses
YAML quoting, so role `pti=on` remains unknown. File text and role inputs are
declarations only: the source checks current `grubby` state separately from
persistent `/etc/default/grub` text, and KICS does not observe role execution,
generated GRUB, reboot or runtime kernel arguments.

V-257804–V-257808 have separate INFO mappings in query
`1927b266-266e-47f5-9dd4-34be9659c1af`. The implementation reviews guarded
literal `install <module> /bin/false` and `blacklist <module>` file fragments
from seven `ansible-core` 2.20.12 writer modules, plus
`community.general.kernel_blacklist` and `community.general.modprobe` 14.1.0.
The official module docs, versioned collection source, defaults, parser cases,
and per-control unknown handling are recorded in the mapping ledger. Neither
collection module writes both STIG directives: `kernel_blacklist` declares a
blacklist only, and persistent `modprobe` removal comments load/options lines.
These are informational configuration reviews, not compliance results.
Comments, file precedence, rendered/external content, actual host identity,
task execution, ISSO exceptions and loaded-module state remain unobservable.

V-257784's query
`a66c96ae-5135-4d61-8809-9097d4503881` reviews declarations for
`[Manager] CtrlAltDelBurstAction=none` across `lineinfile`, `copy`,
`blockinfile`, `template`, `replace`, `assemble`, and `get_url`, plus
`community.general.ini_file`. Literal target paths and exact task-level RHEL 9
guards are required. Templated, assembled, downloaded, and dynamic replacement
content remain unknown; INI section context across file-writing modules,
effective/drop-in precedence, daemon reload, task execution and runtime state
are not evaluated. Versioned module aliases for `lineinfile`, `blockinfile`,
and `replace` are exercised in fixtures. `unarchive` and
`ansible.posix.synchronize` were assessed
but not selected because the task does not safely identify the target file or
destination metadata.

The SSH metadata review covers `ansible.builtin.file`, `copy`, `template`,
`assemble`, `get_url`, `lineinfile` and `blockinfile` declarations for its four mapped controls,
using the versioned `ansible-core` 2.20.12 schemas and exact source-listed
paths. It reports declarations only; rendered content, task ordering and
effective file metadata remain unknown. V-257999 was assessed as a runtime
blocker: an Ansible `command`/`shell` declaration cannot establish the output
of `rpm --verify openssh-server`, so no result predicate is implemented.
The `unarchive` and `ansible.posix.synchronize` metadata schemas were assessed
but not selected: archive members and the synchronize destination host/source
metadata are not sufficiently identifiable from the task declaration alone.

All twelve queries require explicit literal task-level Red Hat distribution
and major-version-9 conditions in the parsed Ansible task. These conditions do
not prove host identity or task execution. Reports review declared
configuration only; they do not establish effective service/package/kernel
state, applicability, approved exceptions, policy approval or compliance.
Commands, templates, dynamic expressions, loops/includes and runtime behavior
are not evaluated beyond literal task fields KICS exposes. Terraform image
IDs, names, metadata and user data do not establish RHEL 9 identity; no
Terraform candidate is implemented.

Enumeration is complete, but representation coverage is not. Continue
systematic provider/module/schema/parser assessment for the remaining controls
and alternative representations. Account, audit, cryptographic-policy,
firewall, PAM, file metadata, boot, logging and remaining SSH candidates are
not yet exhausted; all Terraform representations remain unassessed. Keep
every source control separate and preserve unsupported, manual/runtime,
unverified and blocked states. Findings and clean scans are not compliance
determinations.

Latest integrated validation used the pinned KICS v2.2.3 image: Terraform
parsed 321 files with 42 custom queries and 520 findings; Ansible parsed 193
files with 40 custom queries and 713 findings. Both reports were produced with
zero parse failures and zero query-execution failures. The new
V-257804–V-257808 isolated fixtures parsed 2 files and asserted 12 exact INFO
findings. The RHEL inventory validator confirmed all 445 official source
records and per-control mappings.

## Network Device Management SRG V5R5

The official NDM V5R5 archive was retrieved and all 99 rule identifiers,
versions, severities and titles were reconciled with the inventory. Archive
and XCCDF hashes and the exact XCCDF status/release dates are recorded in
[`source-manifest.json`](source-manifest.json) and the
[NDM coverage assessment](network-device-management-coverage.md).

The first representation batches map V-202017 and V-202020. V-202017 reviews
Cisco IOS XE Terraform `iosxe_username.privilege` and Ansible
`cisco.ios.ios_user` privilege/role declarations. V-202020 reviews
`iosxe_banner.login_banner` and device-specific Ansible banner modules for
IOS, EOS, Junos and VyOS. These are INFO review signals. Generic CLI command
strings and templates are not parsed as device configuration; approved
authorization, banner content, effective behavior, applicability and deployed
state remain unobservable. V-202021's acknowledgment/session behavior is
manual/runtime. A second source/schema batch implements informational
declaration reviews for NTP controls V-202112, V-264307 and V-264308 plus
remote-log controls V-202127 and V-213467. Versioned IOS XE/NX-OS Terraform
resources and IOS/NX-OS/EOS Ansible resource modules are covered; approved
cryptography, authoritative time, synchronization, audit contents, centrality,
boundary applicability and effective delivery remain unobservable. Ten
controls now have INFO review mappings; one is manual/runtime, four account
lifecycle controls and V-202054/V-202055 have source/schema assessments
without a verified query, and the other 82 controls remain unassessed.
A third source/schema-backed batch implements
V-202111 across structured SNMP user-authentication resources and modules for
IOS XE, NX-OS, IOS, Arista EOS, Junos and VyOS. Algorithm declarations do not
establish FIPS validation, crypto-module mode or effective SNMP access.
A fourth source/schema batch implements V-202132 using an IOS XE Terraform
login method-list property and NX-OS Ansible AAA server-host module. The
declarations do not establish boundary-device classification or effective
authentication. Resume from the NDM coverage document; do not
treat guide enumeration completion or declaration findings as representation
coverage or compliance.

The source-backed V-202013–V-202016 assessment covers four separate Medium
controls: automatic auditing of account creation
(`SV-202013r960777_rule` / `SRG-APP-000026-NDM-000208`), account modification
(`SV-202014r960780_rule` / `SRG-APP-000027-NDM-000209`), account disabling
(`SV-202015r960783_rule` / `SRG-APP-000028-NDM-000210`), and account removal
(`SV-202016r960786_rule` / `SRG-APP-000029-NDM-000211`). Their XCCDF
locations and complete checks/fixes are recorded in the NDM coverage ledger.
The reviewed IOS XE `iosxe_aaa_accounting` schema exposes generic accounting
lists but no verified event selector for these distinct lifecycle actions;
external authentication-server audit configuration and event evidence remain
unobservable. No query is selected until a precise static property is
verified.

V-202019 now has an implemented Terraform INFO review query: rule
`SV-202019r960840_rule` (revision `r960840`), SRG
`SRG-APP-000065-NDM-000214`, Medium severity, XCCDF
`U_NDM_SRG_V5R5_Manual-xccdf.xml#Rule[@id='SV-202019r960840_rule']`.
Requirement: “The network device must be configured to enforce the limit of
three consecutive invalid logon attempts, after which time it must block any
login attempt for 15 minutes.” Classification is partially checkable:
versioned IOS XE `iosxe_aaa.local_authentication_max_fail_attempts` exposes
the numeric threshold, but not a lockout duration. Ansible IOS `ios_aaa`,
`ios_aaa_accounting` and `ios_login` dedicated paths were not present in
`cisco.ios v12.0.0`; generic CLI tasks do not provide structured evidence.
The query reports only the threshold and explicitly leaves duration and
effective lockout unknown. Its isolated KICS fixtures passed with 2 parsed
Terraform files and 6 exact findings.

V-202054, rule `SV-202054r984091_rule` (revision `r984091`), SRG
`SRG-APP-000153-NDM-000249`, Medium severity, was assessed against
`U_NDM_SRG_V5R5_Manual-xccdf.xml#Rule[@id='SV-202054r984091_rule']`.
Requirement: “The network device must be configured to authenticate each
administrator prior to authorizing privileges based on assignment of group or
role.” The official check requires an individual authenticator before a
“group authenticator”; the XCCDF discussion defines the latter as a shared
account accessible by multiple uniquely identified individuals. Do not equate
this to an AAA server group. IOS XE `iosxe_aaa_authentication` v1.3.0
server-group method fields, IOS XE `iosxe_username`, and Ansible
`cisco.ios.ios_user` v12.0.0 user declarations do not encode shared credential
use or the required authentication sequence. The source/schema investigation
therefore selected no query; additional device families remain unassessed and
credential-sharing practice, demonstration and effective login behavior
remain manual/runtime. Full check/fix text and versioned schema sources are
recorded in the NDM coverage assessment.

V-202055, rule `SV-202055r960993_rule` (revision `r960993`), SRG
`SRG-APP-000156-NDM-000250`, Medium severity, was assessed against
`U_NDM_SRG_V5R5_Manual-xccdf.xml#Rule[@id='SV-202055r960993_rule']`.
Requirement: “The network device must implement replay-resistant
authentication mechanisms for network access to privileged accounts.” The
official discussion identifies nonces/challenges, TLS, time-synchronous and
challenge-response one-time authenticators. The reviewed IOS XE v1.3.0 AAA
method-list/local-user schemas and Ansible `cisco.ios.ios_user` v12.0.0 do not
expose a replay-resistant mechanism property or establish authentication
server use/session behavior. No query was selected; other provider/collection
schemas remain unassessed, and effective authentication, operational
demonstration and validated results remain manual/runtime.

Resume the remaining control assessment at V-202057
(`SV-202057r984092_rule`, “The network device must enforce a minimum
15-character password length.”). Its source check/fix and candidate schemas
have not yet been assessed in this continuation; the official archive and
version/hash records above remain the source of truth.

Control source/mapping record: V-202132, rule
`SV-202132r1137887_rule` (revision `r1137887`), SRG
`SRG-APP-000516-NDM-000336`, High severity, XCCDF
`U_NDM_SRG_V5R5_Manual-xccdf.xml#Rule[@id='SV-202132r1137887_rule']`.
Requirement: “The network device must be configured to use at least one
authentication server for the purpose of authenticating users prior to
granting administrative access. For boundary devices, two authentication
servers are required.” Classification is partially checkable: the IOS XE
`iosxe_aaa_authentication.logins[*].a1_group` declaration identifies a primary
server-group reference; NX-OS `nxos_aaa_server_host.server_type/address`
identifies declared server hosts. Neither establishes server-group membership,
effective login use, device association, or boundary applicability. Full
official check/fix and schema evidence are recorded in the NDM coverage ledger.

The isolated V-202017 and V-202020 fixture tests passed (Terraform 3 files /
6 and 5 findings; Ansible 3 files / 4 and 8 findings). The NTP fixtures passed
(Terraform 3 / 6; Ansible 3 / 6) and remote-log fixtures passed
(Terraform 3 / 7; Ansible 3 / 6). V-202111 isolated fixtures passed:
Terraform 2 files / 7 findings and Ansible 2 files / 9 findings. V-202132
isolated fixtures passed: Terraform 2 / 5 and Ansible 2 / 6. V-202019
isolated fixtures passed: Terraform 2 / 6. Full custom-query-tree tests
passed with zero parse or query failures: Terraform 321 files / 42 queries /
520 findings; Ansible 187 files / 37 queries / 640
findings. Exact expected
findings, including unknown, dynamic, alias and unrelated cases, are checked
in isolated and full-tree runs. Existing CI discovers the tests and publishes
JSON reports.

## Network Infrastructure Policy STIG assessment

The Network Infrastructure Policy STIG V10R7 inventory has been reconciled
against all 67 rules in the official archive and the byte-identical pinned
public XCCDF mirror. Source details,
per-control classifications, Terraform/Ansible representation gaps,
parser/tooling evidence, and exact resumption steps are in the
[coverage assessment](network-infrastructure-policy-coverage.md) and
[67-control mapping register](network-policy-mapping.csv).

V-251358 reuses four Terraform and four Ansible cross-cloud Internet-route
review queries; these identify declared routes only and do not establish a
perimeter bypass. V-251368 now has 12 query variants across Terraform and
Ansible for AWS, Azure, Google Cloud, and OCI security groups, network ACLs,
firewall rules, NSGs, and OCI security lists. Each is informational and does
not infer enclave applicability, deny-by-default behavior, or effective
traffic. The mapping retains a separate row for each of the 67 controls.
Twenty controls are manual/runtime; the remaining partial controls and
additional cloud representations are not fully assessed.

The pinned KICS `v2.2.3` AMD64 image and Terraform/Ansible parser shapes were
verified. The V-251368 fixture suite and full custom query-tree tests verify
isolated and full-tree runs, including result counters, query IDs, findings,
search keys, file/line attribution, and execution/parse errors.
`.github/workflows/kics-review.yml` runs the inventory check and isolated
fixture suites, performs complete Terraform/Ansible custom-tree scans, and
publishes JSON reports as workflow artifacts. Comprehensive representation
enumeration remains incomplete.

The [inventory](control-inventory.md) enumerates 854 controls from public copies of
the named Manual XCCDF files. Only the Network Infrastructure Policy archive
has been reconciled in this batch. Reconcile the other guides against their
official zips before treating their source inventories as verified. Do not create a
compliance claim from an IaC finding or from a clean scan.

## Cloud guide batch status

Batch 1 adds two informational Google Cloud firewall logging review queries.
Batch 2 adds an Azure Terraform Firewall Policy IDPS mode review query.
Batch 3 adds an AWS Terraform Network Firewall log-type review query.
Batch 4 adds OCI Terraform and Ansible flow-log enabled-state review queries.
Batch 5 adds an Azure Terraform IDPS exception review query.
Batch 6 adds AWS Terraform and Ansible stateless default-action review queries.
Batch 7 adds an AWS Terraform stateless matching-rule action review query.
Batch 8 adds an AWS Terraform outbound server-certificate revocation review query.
The latest batches add Azure and OCI Terraform and Ansible NSG all-protocol
reviews, an Azure Terraform flow-log enabled-state review, Google Terraform and
Ansible firewall all-protocol reviews, an AWS Terraform ALB revocation-source
review, and Azure, Google and OCI Terraform/Ansible default Internet route
reviews.
The [coverage document](cloud-query-coverage.md) identifies source controls,
provider/collection versions, exact properties, behavior and limitations.
None of these queries establishes a control violation or infers network topology.
The control IDs, source checks and individual blockers are in the
[Cloud gate table](control-inventory.md#cloud-guide-implementation-gate).

## Network Infrastructure Policy query batch

The V10R7 source is reconciled, while representation coverage remains
partial. Control mappings promoted after versioned source and KICS parser
verification include:

* V-251338 reviews OCI Network Firewall Policy `INSPECT` rule action and
  intrusion detection/prevention type in Terraform and Ansible; unknown rule
  actions, types and lists are also reviewed where identifiable. It does not
  establish monitored traffic, enclave applicability, or operating status.
* V-251358 reuses four Terraform and four Ansible default-Internet-route
  queries. They identify declared external route targets for review, not
  perimeter bypass.
* V-251360 reviews NAT gateway declarations across four Terraform providers
  and AWS, Azure and OCI Ansible modules. It cannot identify SIPRNet scope,
  exceptions, private address space, or effective deployment.
* V-251367 reviews OCI inspection settings and Google Cloud application-layer
  security profile types. These are review signals, not proof of a DPI
  solution or perimeter coverage.
* V-251368 has 17 purpose-specific query variants for AWS security groups and
  standalone NACL rules, Azure NSG and Firewall Policy rules, Google VPC and
  Network Firewall Policy rules, and OCI NSG/security-list rules across
  Terraform and Ansible, including OCI Network Firewall Policy child-rule
  actions in both representations. Two existing AWS Network Firewall
  stateless-action queries are reused with NIP-specific messages (19 query
  IDs total).

The OCI Network Firewall Policy rule representation was added after validating
the versioned provider and collection schemas and the pinned KICS parser
payloads. Its isolated fixtures cover explicit ALLOW, other/unselected
actions, missing/null/templated action, dynamic rules, module aliases, and
unrelated tasks. AWS Terraform `aws_network_acl` inline ingress and egress
rules are now also reviewed by the existing NACL query. The isolated suite
passed for all 17 purpose-specific V-251368 variants (113 expected
informational findings), and the full custom-tree scans passed: 291
Terraform files / 32 queries / 443 findings and 145 Ansible files / 20
queries / 319 findings before the V-251338 fixtures were added. With those
fixtures, the full trees pass: 295 Terraform files / 33 queries / 462 findings
and 149 Ansible files / 21 queries / 342 findings, with zero parse or
query-execution failures. The new isolated OCI inspection suites pass with
9 Terraform and 12 Ansible findings.

Known representation gaps include other unassessed AWS NACL representations,
Google and AWS Ansible Network Firewall modules, and candidates for the remaining
partially checkable controls. Full representation enumeration remains incomplete.
See the [NIP coverage
assessment](network-infrastructure-policy-coverage.md) and
[mapping register](network-policy-mapping.csv).

### Remaining controls and blockers

Highest source severity first (severity is XCCDF severity, not implementation
priority):

| Severity | Controls remaining | Blocker to a static query |
|---|---|---|
| High | V-259863 | AWS, Azure, OCI and Google all-protocol rules are partially observed; boundary identity, applicability, source/destination restrictions and effective stack remain unverified. |
| High | V-259864 | AWS, Azure, Google and OCI default Internet routes are partially observed; application exposure, effective routing, resource association and CAP/VDSS traversal remain unverified. |
| High | V-259867 | Azure mode and exceptions, AWS stateless actions, and Google IDS alert scope are partially observed; effective IDPS, prevention, inheritance, match criteria, protected scope, placement, SLA/architecture, and CSSP connection remain unverified. |
| High | V-259870 | AWS outbound server-certificate actions and ALB client-certificate expiry are partially observed; applicability to user/machine sessions, revocation checking and effective certificate-path behavior remain unknown. |
| High | V-259871 | AWS ALB client-authentication mode and declared revocation-source fields are partially observed; CRL content and approval, association, PKI integration and applicability remain unverified. |
| Medium | V-259865 | AWS Inspector EC2 scan scope is partially observed; workload applicability, scanner qualification, operating scans, reporting and CSSP communication remain unverified. |
| Medium | V-259866 | AWS, Azure, OCI and Google all-protocol rules are partially observed; management/data roles and effective separation remain unverified. |
| Medium | V-259868 | GCP rule logging, AWS Network Firewall log types and OCI/Azure flow-log state can be reviewed, but inbound coverage and continuous detection remain unproven. |
| Medium | V-259869 | GCP rule logging, AWS Network Firewall log types and OCI/Azure flow-log state can be reviewed, but outbound coverage and continuous detection remain unproven. |

The mapped configuration surfaces now have informational checks across the
four providers in the listed Terraform and Ansible representations. They do
not cover every cloud API, resource, task location or syntax. Remaining work
is evidence-bound: reconcile the official Cloud SRG zip; review uncovered
representations only after schema and parser verification; and obtain
deployed-state, approval and runtime evidence for the blockers above. Do not
infer application roles, route associations, CAP/VDSS topology or CRL approval.

## Test result for this batch

* Google firewall protocol: `python3 tests/test_gcp_firewall_protocol.py`,
  4 Terraform files / 11 findings and 4 Ansible files / 11 findings.
  AWS ALB revocation source: `python3 tests/test_aws_alb_revocation_source.py`,
  3 Terraform files / 7 findings. Tests verify isolated and full-tree query
  loading, scan failures, exact counts, messages, search keys and attribution.
* Azure NSG protocol: `python3 tests/test_azure_nsg_protocol.py`, 3 Terraform
  files / 5 findings and 3 Ansible files / 5 findings. Azure flow log:
  `python3 tests/test_azure_flow_log.py`, 3 Terraform files / 4 findings.
  Each checks isolated and full-tree loading, scan failures, finding counts,
  search keys, messages and line attribution.
* OCI NSG protocol: `python3 tests/test_oci_nsg_protocol.py`, 3 Terraform
  files / 6 findings and 3 Ansible files / 6 findings, with the same checks.
* Cross-cloud default routes: `python3 tests/test_crosscloud_default_routes.py`,
  3 fixture files per representation; Azure 5 Terraform / 5 Ansible findings,
  Google 4 / 4 and OCI 6 / 5. All six isolated and full-tree scans passed.
* Pinned standard KICS container identity/version: **passed**. The amd64 image
  reported `Keeping Infrastructure as Code Secure v2.2.3`.
* Terraform and Ansible GCP query fixtures: **passed** with
  `python3 tests/test_firewall_logging.py`: 10 Terraform files / 7 expected
  review findings and 13 Ansible files / 11 expected review findings. The
  command verifies counts, file/line attribution, status messages, query
  loading and scan errors; see
  [coverage](cloud-query-coverage.md) for its scope and limitations.
* Google Cloud IDS alert-scope fixtures: **passed** with
  `python3 tests/test_gcp_cloud_ids_alert_scope.py`: 14 Terraform files /
  14 review findings. The examined Ansible collection has no dedicated
  Cloud IDS endpoint module.
* Azure Terraform IDPS mode fixtures: **passed** with
  `python3 tests/test_azure_idps.py`: 11 files / 9 expected review findings.
  The Azure Ansible module does not expose the corresponding property.
* Azure Terraform IDPS exception fixtures: **passed** with
  `python3 tests/test_azure_idps_exceptions.py`: 15 files / 13 review findings.
* AWS Terraform Network Firewall logging fixtures: **passed** with
  `python3 tests/test_aws_network_firewall_logging.py`: 15 files / 14 review
  findings. The examined AWS Ansible module does not expose those settings.
* AWS stateless default-action fixtures: **passed** with
  `python3 tests/test_aws_stateless_defaults.py`: 16 Terraform files / 13
  review findings and 16 Ansible files / 12 review findings.
* AWS stateless matching-rule fixtures: **passed** with
  `python3 tests/test_aws_stateless_rules.py`: 20 Terraform files / 20 review
  findings. The examined Ansible module supports only stateful groups.
* AWS server-certificate revocation fixtures: **passed** with
  `python3 tests/test_aws_tls_revocation.py`: 20 Terraform files / 17 review
  findings. No dedicated equivalent in the examined Ansible collection was found.
* AWS ALB client-certificate expiry fixtures: **passed** with
  `python3 tests/test_aws_alb_client_certificate_expiry.py`: 18 Terraform
  files / 13 review findings. The examined Ansible module does not expose
  mutual authentication.
* AWS ALB client-authentication fixtures: **passed** with
  `python3 tests/test_aws_alb_client_authentication.py`: 19 Terraform files /
  18 review findings, including verify mode whose approved revocation source
  remains unknown. The examined Ansible module does not expose these fields.
* AWS Inspector EC2 scan-scope fixtures: **passed** with
  `python3 tests/test_aws_inspector_ec2_scan_scope.py`: 18 Terraform files /
  16 review findings. The examined Ansible collections have no dedicated
  Inspector enabler module.
* AWS internet-gateway route fixtures: **passed** with
  `python3 tests/test_aws_internet_gateway_routes.py`: 14 Terraform files /
  13 review findings and 14 Ansible files / 13 review findings.
* AWS all-protocol ingress fixtures: **passed** with
  `python3 tests/test_aws_all_protocol_ingress.py`: 11 Terraform files /
  9 review findings and 16 Ansible files / 13 review findings.
* AWS boundary protocol fixtures: **passed** with
  `python3 tests/test_aws_boundary_protocols.py`: 11 Terraform files /
  10 review findings and 18 Ansible files / 19 review findings.
* OCI flow-log fixtures: **passed** with `python3 tests/test_oci_flow_logs.py`:
  10 Terraform files / 7 review findings and 12 Ansible files / 9 review
  findings. Unknown source services are an explicitly documented gap.

## Release and upstream evidence

The test baseline is the standard
`checkmarx/kics` v2.2.3, Linux AMD64 manifest
`checkmarx/kics@sha256:8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816`.
The registry manifest identified this platform-specific digest and the image
reported `v2.2.3`; other architectures require their own verified digest.
The fixture test script pins this digest. Image retrieval and the probes below
used the standard image, not a custom build.

Versioned upstream references: [release](https://github.com/Checkmarx/kics/releases/tag/v2.2.3),
[query authoring](https://github.com/Checkmarx/kics/blob/v2.2.3/docs/creating-queries.md),
[CLI](https://github.com/Checkmarx/kics/blob/v2.2.3/docs/commands.md),
[Dockerfile](https://github.com/Checkmarx/kics/blob/v2.2.3/Dockerfile),
[Terraform example](https://github.com/Checkmarx/kics/blob/v2.2.3/assets/queries/terraform/aws/db_instance_storage_not_encrypted/query.rego),
[Ansible example](https://github.com/Checkmarx/kics/blob/v2.2.3/assets/queries/ansible/aws/db_instance_storage_not_encrypted/query.rego),
[Ansible library](https://github.com/Checkmarx/kics/blob/v2.2.3/assets/libraries/ansible.rego),
and [Terraform library](https://github.com/Checkmarx/kics/blob/v2.2.3/assets/libraries/terraform.rego).

Separate scans of minimal files in the candidate container with `-d` showed
Terraform at `input.document[i].resource.aws_db_instance.probe` and an
Ansible task at `input.document[i].playbooks[0]["community.aws.rds_instance"]`.
Both documents have `id` and `file`; they are not interchangeable. The Ansible
library exposes `tasks[id][t]` and handles task blocks as implemented upstream;
verify its treatment of plays, includes, roles and unnamed tasks for each
fixture, rather than assuming it resolves them. Expressions, aliases,
interpolation, modules, templates, conditionals, loops, task ordering and
runtime state need their own tests. The image contains the bundled libraries;
use them instead of copying or overriding them. The upstream query examples
are parser examples, not proof of STIG coverage or correct unknown handling.

Each Rego query uses `package Cx` and `CxPolicy[result]`. Upstream documents
`documentId`, `searchKey`, `issueType`, `keyExpectedValue`, `keyActualValue`,
and `searchLine`/`searchValue` as applicable. A `searchKey` alone does not
prove line attribution. Use `--payload-lines` and the common library's
`build_search_line` where supported; verify actual file and line in reports.
Upstream expected-result examples include `queryName`, `severity`, `line`,
and, for some fixtures, `fileName`.

## Proposed layout and metadata

Following the tagged upstream authoring layout, start with:

```text
queries/
  ansible/<provider-or-common>/<stable-slug>/
    query.rego
    metadata.json
    test/
      positive.yaml
      negative.yaml
      positive_expected_result.json
  terraform/<provider-or-common>/<stable-slug>/
    query.rego
    metadata.json
    test/
      positive.tf
      negative.tf
      positive_expected_result.json
docs/
  control-inventory.md
  implementation-plan.md
```

Additional fixtures should isolate each meaningful case. Do not put unrelated
control mapping fields in KICS metadata without checking its loader: maintain
a separate mapping from stable query UUID to guide, version, control IDs,
source URLs, full requirement, observable predicate, exceptions, and evidence
limitations. Keep distinct control IDs even when a predicate is shared.
Generate and persist a unique UUID and `descriptionID` per query, check for
collisions with bundled and custom queries, and never recycle IDs. Upstream
metadata includes `id`, `queryName`, `severity`, `category`,
`descriptionText`, `descriptionUrl`, `platform`, `descriptionID`,
`cloudProvider` where appropriate, `cwe`, and `riskScore`; use valid values
from the tagged guidelines and document any severity judgment. Avoid claiming
an entire control is enforced in metadata.

The GCP, Azure, AWS and OCI queries use this layout. Their custom discovery and fixtures
are exercised with the pinned image by the test scripts above.

## Candidate A1 — Ansible kube-proxy file mode

**Status: design candidate only, not verified or ready to implement.** Trace:
[Kubernetes V-242447, V2R6](https://www.stigviewer.com/stigs/kubernetes/2026-02-12/finding/V-242447).
Its full requirement and applicability must be verified against the complete
guide. No other control is claimed by this candidate.

* Target only `ansible.builtin.file` (and short alias `file` if confirmed by
  fixtures), `path`/documented aliases, `state`, and `mode`, for
  [ansible-core 2.18.0](https://github.com/ansible/ansible/blob/v2.18.0/lib/ansible/modules/file.py).
  Its [mode documentation](https://github.com/ansible/ansible/blob/v2.18.0/lib/ansible/plugins/doc_fragments/files.py)
  says omitted mode preserves an existing object's mode or uses umask for a new
  object. This is not evidence that the actual running kube-proxy uses that
  path. Terraform has no proposed equivalent: no resource/property or provider
  version has been validated for managing this host file.
* Selection requires an explicitly supplied, literal kube-proxy kubeconfig
  path whose relationship to `--kubeconfig` is independently established.
  Never guess a fixed path or infer identity from a task name; do not flag
  unrelated `file` tasks. If a trustworthy scope mechanism cannot be
  implemented and tested without creating misleading results, defer A1.
* For a selected task with a supported literal, quoted octal mode, a mode
  granting permissions outside `0644` is a candidate violation; a mode with
  no extra permission bits is a negative case. Check special bits separately;
  confirm the guide's interpretation of “more restrictive” before coding.
  `state: absent`, links, directories, task sequencing, and later overrides
  require explicit design; do not misclassify removal or a link as an ordinary
  managed file.
* Missing `mode` is **unknown**, not automatically a violation or compliant:
  the effective value depends on pre-existing state or umask. Templated,
  symbolic, numeric/YAML-coerced, malformed, or otherwise unsupported modes,
  and unresolved path, state or task condition, are **unknown**. An unknown
  must be surfaced separately as review-needed, not silently counted as a
  pass or presented as a definite violation. If the KICS reporting mechanism
  cannot represent this reliably without flagging unrelated resources, defer
  the check and record the coverage gap.
* Proposed fixtures: selected literal path with `mode: '0666'` (positive),
  `mode: '0644'` and `mode: '0600'` (negative), extra special bits, missing
  mode, template expression, symbolic mode, numeric input, unknown path or
  state, absent state, link, unrelated path/module, and conflicting tasks.
  Assert report category, exact count, file, and line for each case. The
  unknown cases need separate expected review results or an explicit
  externally reported coverage limitation, never a success-shaped fallback.
  Include playbook and task-file input forms and the supported alias forms.

Even a negative fixture means only that this task declares a bounded mode.
It does not prove the target exists, is selected by the running process, is
the effective file after all tasks, or has approved runtime permissions.

## Incremental delivery

1. Obtain authoritative, complete snapshots of all six guides. Record
   versions, release dates, source links, checks, fixes, applicability, and
   per-control classification; reconcile IDs and counts. Keep source versions
   and profile differences explicit. Resolve ambiguous or unavailable source
   text before proposing checks. Use the official Cyber Exchange zip for each
   guide rather than a mirror, verify its file hash when supplied, reconcile
   the zip XCCDF against [`control-inventory.csv`](control-inventory.csv),
   and replace or flag any discrepant row.
2. Agree on supported deployment scope, providers/modules and exact versions,
   resource representations and how scope and unknowns are reported.
   Document organizational, runtime and unsupported cases rather than
   fabricating resource mappings. Verify source controls and API semantics for
   each candidate.
3. Validate image pin and custom discovery using a minimal isolated probe.
   Decide whether A1's explicit path selection and unknown reporting are
   feasible. If so, implement A1 with its positive, negative and edge fixtures;
   otherwise record why it is deferred. Check bundled queries first and
   explain any overlap, without suppressing results.
4. Add one narrowly scoped, verified Terraform predicate and one genuinely
   supported Ansible predicate at a time, independently mapped to controls.
   Require exact provider/module version evidence, defaults, expression
   behavior and fixtures before each addition. Expand guide by guide; do not
   infer a Terraform check from an Ansible check or vice versa.
5. Reconcile coverage and source changes per release. Publish the inventory,
   unsupported cases and manual evidence alongside results. Never merge,
   suppress, or waive other scanner outputs.

## Test and execution strategy

For every future query, test each positive and negative independently and
assert exact IDs, counts, file names and lines from KICS JSON output. Include
missing, explicit good/bad, unknown/expression, unrelated, invalid,
multiple-resource and relevant nested input cases. Capture parser payloads
separately for Terraform and Ansible; compare with the generated report.
Exercise failure paths: bad metadata/Rego, missing queries, parse errors and
timeouts must fail the test, not appear as zero findings. Validate that the
expected number of queries actually loads. A clean report does not mean a
control passed.

Use the standard pinned container with read-only mounts for query and input
directories and a writable output directory. A generic
isolated scan shape is:

```sh
docker run --rm --network none -e DISABLE_CRASH_REPORT=0 \
  -v "$PWD/queries:/queries:ro" \
  -v "$PWD/path-to-fixtures:/input:ro" \
  -v "$PWD/path-to-output:/output" \
  checkmarx/kics@sha256:8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816 \
  scan -p /input -q /queries -t Ansible -o /output \
  --report-formats json --ignore-on-exit results --no-progress
```

Run Terraform separately with `-t Terraform`. Substitute real fixture/output
paths and verify discovery and result shape. `--ignore-on-exit results` prevents findings
from failing a scan while retaining engine errors, but the fixture assertion
must still fail on incorrect findings. For independent scanner evaluation,
keep Checkov, KICS and ansible-lint reports separate; the scan gate concerns
successful completion and report production, not absence of findings. The
stricter fixture suite independently fails on mismatched expectations.

## Open questions for review

* Can the six complete, exact Cyber Exchange zip snapshots be supplied or made reachable?
  Which versions and profiles are authoritative for this project?
* Which Terraform providers/versions, Ansible collections/core versions,
  device vendors, cloud services and deployment patterns are in scope?
* Is the proposed Linux AMD64 KICS digest acceptable, and which other
  architectures need pinned manifests?
* How will operators provide trusted resource identity, policy exceptions,
  approved values, and runtime evidence without implying static compliance?
* How should unknowns and unsupported constructs be surfaced in KICS reports
  and coverage summaries while keeping them distinct from violations?
* For A1, can the selected kube-proxy path be safely associated with the
  running process, and what interpretation of `0644 or more restrictive`
  and special bits is approved?
