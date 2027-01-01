# Network Device Management SRG coverage

Assessment date: 2026-12-31.

## Source and enumeration

Scope is the Network Device Management Security Requirements Guide V5R5.
The [official Cyber Exchange archive](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_NDM_V5R5_SRG.zip)
was retrieved from the official archive URL on 2026-12-30. The Cyber Exchange
catalog page is JavaScript-rendered; the primary source used for control
verification was the downloaded official archive, not a public mirror.
Archive SHA-256:
`d6f4415ed5cb4d4c5e589b3e8060203f43742b490aa30be479c774c6ef292a92`.
The embedded `U_NDM_SRG_V5R5_Manual-xccdf.xml` SHA-256 is
`b63793befe19ba4ede75f8ed2155c97942b96571339cb6faa2599c646995b3cb`.
Its XCCDF benchmark version is 5, accepted status date is 2026-05-23, and
the release label is Release 5, Benchmark Date 01 Jul 2026.

All 99 XCCDF rules were matched to the repository inventory by the full
`SV-..._rule` identifier. Rule versions, severities and complete requirement
titles match for all 99; there are no missing or extra rules. The
machine-readable rows are in [`control-inventory.csv`](control-inventory.csv).
Each source location is the archive's XCCDF filename plus that row's `rule_id`
(for example,
`U_NDM_SRG_V5R5_Manual-xccdf.xml#Rule[@id='SV-202020r960843_rule']`).
The inventory's release, source status, classification and rationale are
not evidence of device applicability or deployed compliance.

**Enumeration is complete for this release. Representation assessment is
incomplete.** The inventory's pre-existing generic "partially checkable"
classification is not a substitute for the per-control provider/module
assessment requested here. V-202017 and V-202020 have verified mappings; V-202021 is classified
manual/runtime. A second source/schema investigation and query batch covers
V-202112, V-264307, V-264308, V-202127 and V-213467. A third source/schema
batch implements V-202111. V-202132 has a fourth implemented query batch.
V-202019 has an implemented Terraform attempt-threshold review; its
15-minute-duration and Ansible representation coverage remain incomplete.
V-202054 and V-202055 have source/schema assessments but no verified static
mapping.
V-202013–V-202016 have control-specific source/schema reviews but no verified
event-selector query. V-202051 has a source/schema assessment and an
unimplemented local-account declaration candidate, described below. The other
81 controls have not yet received a
control-specific provider/module assessment. Representation
coverage remains incomplete for all controls. No Terraform or Ansible
configuration is deployed or executed by these checks.

## Assessed candidate: V-202051 local accounts

The official archive was retrieved again and its recorded SHA-256 verified on
2026-12-31. `U_NDM_SRG_V5R5_Manual-xccdf.xml#Rule[@id='SV-202051r1051115_rule']`
is `SRG-APP-000148-NDM-000346`, medium. Its full requirement is: "The
network device must be configured with only one local account to be used as
the account of last resort in the event the authentication server is
unavailable." The check calls for reviewing whether a last-resort account is
configured, whether default administrative and vendor accounts are disabled,
removed or renamed where possible, and whether the credentials are in a
sealed envelope in a safe; it identifies absence of one last-resort account
as a finding. The fix is: "Configure the device to only allow one local
account for use as the account of last resort."

| Candidate | Verified versioned schema | Intended observation and unresolved behavior |
|---|---|---|
| Terraform `iosxe_username.name` | Cisco IOS XE provider `v1.3.0`, [resource schema](https://github.com/CiscoDevNet/terraform-provider-iosxe/blob/v1.3.0/docs/resources/username.md), retrieved 2026-12-31; `name` required, `device` optional. | A local-user resource is a reviewable declaration, not proof of its purpose or the device's total users. Missing/null/expressions and `count`/`for_each` require explicit unknown handling; device targeting and other declarations cannot safely be assumed to share a device. |
| Ansible `cisco.ios.ios_user`, `ios_user` | `cisco.ios v12.0.0`, [module source](https://github.com/ansible-collections/cisco.ios/blob/v12.0.0/plugins/modules/ios_user.py), retrieved 2026-12-31; individual `name` or mutually exclusive `aggregate` (aliases `users`, `collection`), `state` defaults to `present`, `purge` defaults to `false` and excludes the `admin` user. Aggregate entries also have a `state`. | Review declarations and whether state/list membership is known; do not treat an `absent` declaration as an existing account, expand templates or loops, infer device inventory, or equate `purge` with a known effective account set. |

The existing V-202017 queries select these modules/resources and report
privilege/role, but their messages and predicates do not review last-resort
use or account-list state and cannot yet be mapped to V-202051. On 2026-12-31
`python tests\test_ndm_user_authorization.py` passed six Terraform and four
Ansible exact findings, including existing unknown/alias fixtures. Payloads
from the pinned KICS image confirm resource-level `name`, literal `for_each`
expressions rendered as `${...}`, Ansible module dictionaries and null values
in these fixtures; they do not establish all parser shapes needed for a new
account query.
This candidate is **unimplemented**, not a coverage claim. Next, inspect the
pinned KICS payload for literal, null, template, aggregate/alias, per-entry
state, absent, purge, loop and multiple-device fixtures; design and test a
separate INFO account-declaration review that never discloses credentials,
asserts account purpose or counts effective accounts. Check bundled and
repository IDs before adding metadata. Last-resort designation, runtime AAA
fallback, complete effective account inventory, device scope, vendor default
status and physical credential custody require external evidence. Other
device providers and collections remain unassessed.

## Verified candidate representation: V-202017

Source rule `SV-202017r1137874_rule`, version
`SRG-APP-000033-NDM-000212`, High severity. Requirement: "The network device
must be configured to assign appropriate user roles or access levels to
authenticated users." The official check says that centralized AAA group
authorization can satisfy the objective and otherwise requires enforced
privilege levels and command authorizations. The query therefore reports
device-specific local-user privilege/role declarations for review only; it
does not infer that local accounts are in use or that central AAA is absent.

| IaC representation | Stable version and schema source | Property behavior/default | Mapping |
|---|---|---|---|
| Terraform `iosxe_username` | Cisco IOS XE provider `v1.3.0`, [resource schema](https://github.com/CiscoDevNet/terraform-provider-iosxe/blob/v1.3.0/docs/resources/username.md) | `name` required; `privilege` optional number 0–15. No privilege default is documented; missing/null/expression values are unknown. | Implemented informational review query. |
| Ansible `cisco.ios.ios_user` | Collection `cisco.ios v12.0.0`, [versioned module source](https://github.com/ansible-collections/cisco.ios/blob/v12.0.0/plugins/modules/ios_user.py) | `privilege` is integer 1–15; `view` and alias `role` are strings. Aggregate aliases `aggregate`, `users`, and `collection` exist; the query marks lists as not expanded. No authorization default is asserted. | Implemented informational review query for explicitly named tasks; aggregate entries remain unresolved. |

Literal privilege/role values, missing/null/expression properties, multiple
users, templated aggregate lists, aliases, and unrelated tasks are exercised
by fixtures. Ansible `ios_config` command strings remain unparsed. Role
appropriateness, privilege-to-command mappings, effective enforcement, AAA
broker configuration, account applicability, and device state remain
unobservable.

## Verified candidate representation: V-202020

Source rule `SV-202020r960843_rule`, version
`SRG-APP-000068-NDM-000215`, Medium severity. Requirement:
"The network device must display the Standard Mandatory DoD Notice and Consent
Banner before granting access to the device." The XCCDF check requires a
DoD-approved banner formatted under DTM-08-060 and supplies both the full
1300-character-capable text and the short text for systems with severe
display limitations. The check text, not just the title, was verified against
the downloaded official XCCDF.

The following documented, version-pinned IaC surfaces expose a device-specific
pre-access banner setting. Their versions are current stable releases checked
through their upstream release endpoints on 2026-12-30:

| IaC representation | Stable version and schema source | Property behavior/default | Mapping |
|---|---|---|---|
| Terraform `iosxe_banner` | Cisco IOS XE provider `v1.3.0`, [resource schema](https://github.com/CiscoDevNet/terraform-provider-iosxe/blob/v1.3.0/docs/resources/banner.md) and [generated definition](https://github.com/CiscoDevNet/terraform-provider-iosxe/blob/v1.3.0/gen/definitions/banner.yaml) | `login_banner` is an optional, computed string. No default banner content is documented; absent/null/computed values are unknown, not compliant. | Implemented informational review query; it reports an explicit nonempty literal login banner or an unresolved login-banner value on the identifiable resource. |
| Ansible `cisco.ios.ios_banner` | Collection `cisco.ios v12.0.0`, [versioned module source](https://github.com/ansible-collections/cisco.ios/blob/v12.0.0/plugins/modules/ios_banner.py) | `banner` is required with `login` as a choice; `text` is a multiline string; `state` defaults to `present`. | Implemented informational review query. |
| Ansible `arista.eos.eos_banner` | Collection `arista.eos v12.3.0`, [versioned module source](https://github.com/ansible-collections/arista.eos/blob/v12.3.0/plugins/modules/eos_banner.py) | `banner` is required; `login` is a choice; `text` is a multiline string; `state` defaults to `present`. | Implemented informational review query. |
| Ansible `junipernetworks.junos.junos_banner` | Collection `junipernetworks.junos v11.0.0`, [versioned module source](https://github.com/ansible-collections/junipernetworks.junos/blob/v11.0.0/plugins/modules/junos_banner.py) | `login` is explicitly documented as the system login message before authentication; `motd` is after successful authentication. `text` is a multiline string, `state` defaults to `present`, and `active` defaults to `true`. | Implemented informational review query; inactive configurations are reported as inactive/unknown review signals, not treated as active. |
| Ansible `vyos.vyos.vyos_banner` | Collection `vyos.vyos v6.2.0`, [versioned module source](https://github.com/vyos/vyos.vyos/blob/6.2.0/plugins/modules/vyos_banner.py) | `banner` choices are `pre-login` and `post-login`; `text` is multiline; `state` defaults to `present`. | Implemented informational review query for `pre-login`. |

`cisco.nxos.nxos_banner` in `cisco.nxos v14.1.0` documents only `exec` and
`motd` banner choices, not a pre-access/login option, so it is not selected
for this control. Stable collection release versions and release dates checked
2026-12-30: `cisco.ios v12.0.0` (2026-12-15),
`cisco.nxos v14.1.0` (2026-12-16), `arista.eos v12.3.0` (2026-09-17),
`junipernetworks.junos v11.0.0` (2025-08-19),
`vyos.vyos 6.2.0` (2026-10-27), and `ansible.netcommon v8.8.1`
(2026-12-15). The generic `ansible.netcommon.cli_config`/vendor
`*_config` modules accept command text or templates; unparsed command strings
and rendered templates are not treated as verified banner configuration.

The query reports only a declared, device-specific banner configuration
surface and its parse-visible state. It does not claim that a literal matches
the approved wording, that the platform displays it before access, that the
banner persists, or that a user must acknowledge it. Terraform's
`iosxe_banner` optional/computed field also means a missing value cannot be
treated as absent from effective device state. Expressions, nulls and
unsupported structures remain unknown. A clean result does not establish
that a device or control is in scope.
KICS v2.2.3 exposes Ansible tasks under parsed playbook task objects; the query
walks those task objects and its tests assert location at the module key.
Imported roles/tasks, dynamically included task files, and execution-time
task expansion are not established by these fixtures.

V-202021 (banner persistence until acknowledgment and explicit logon action)
is not mapped: the verified banner modules only declare text/type/state and do
not expose an acknowledgment or effective session-behavior property.

## Second representation batch: NTP and remote log destinations

The official check and fix text for this batch was read from the pinned
V5R5 XCCDF rules below. The inventory stores the XCCDF rule ID (including its
`r<revision>` suffix) separately from the SRG requirement identifier.

| Control and source rule | Requirement title and official check/fix | Classification and static limit |
|---|---|---|
| V-202112; `SV-202112r961506_rule`; `SRG-APP-000395-NDM-000347`; Medium | **The network device must authenticate Network Time Protocol sources using authentication that is cryptographically based.** Check: “Review the network device configuration to determine if the network device authenticates NTP endpoints before establishing a local, remote, or network connection using authentication that is cryptographically based. If the network device does not authenticate Network Time Protocol sources using authentication that is cryptographically based, this is a finding.” Fix: “Configure the network device to authenticate Network Time Protocol sources using authentication that is cryptographically based.” | Partially checkable: a structured authentication toggle, key reference, or algorithm field can be reported, but cryptographic strength, FIPS validation, key acceptance, and effective NTP behavior require external/device evidence. |
| V-264307; `SV-264307r984162_rule`; `SRG-APP-000920-NDM-000320`; Medium | **The network device must be configured to synchronize system clocks within and between systems or system components.** Check: “Verify the network device is configured to synchronize system clocks within and between systems or system components. If the network device is not configured to synchronize system clocks within and between systems or system components, this is a finding.” Fix: “Configure the network device to synchronize system clocks within and between systems or system components.” | Partially checkable: declared NTP server/peer/master settings are reviewable; successful synchronization, active state, source reachability, and device scope are not established. |
| V-264308; `SV-264308r984165_rule`; `SRG-APP-000925-NDM-000330`; Medium | **The network device must be configured to compare the internal system clocks on an organization-defined frequency with organization-defined authoritative time source.** Check: “Verify the network device is configured to compare the internal system clocks on an organization-defined frequency with organization-defined authoritative time source. If the network device is not configured to compare the internal system clocks on an organization-defined frequency with organization-defined authoritative time source, this is a finding.” Fix: “Configure the network device to compare the internal system clocks on an organization-defined frequency with organization-defined authoritative time source.” | Partially checkable: NTP source declarations are visible, but approved authority, required frequency, source trust, and actual clock comparison cannot be derived from the IaC declarations. |
| V-202127; `SV-202127r961860_rule`; `SRG-APP-000515-NDM-000325`; Medium | **The network device must off-load audit records onto a different system or media than the system being audited.** Check: “Check the network device configuration to determine if the device off-loads audit records onto a different system or media than the system being audited. If the device does not off-load audit records onto a different system or media, this is a finding.” Fix: “Configure the network device to off-load audit records onto a different system or media than the system being audited.” | Partially checkable: configured remote log destination declarations are reviewable, but whether they receive audit records and are separate from the audited system requires external evidence. |
| V-213467; `SV-213467r1137890_rule`; `SRG-APP-000516-NDM-000350`; High | **The network device must be configured to send log data to at least one central log server for the purpose of forwarding alerts to the administrators and the information system security officer (ISSO). For boundary devices, two log servers are required.** Check: “Verify the network device is configured to send log data to at least one central log server. For boundary devices, verify the network device is configured to send log data to at least two central log servers. If the network device is not configured to send log data to at least one central log server, this is a finding. If the network boundary device is not configured to send log data to at least two central log servers, this is a finding.” Fix: “Configure the network device to send log data to at least one central log server. Configure the network boundary device to send log data to at least two central log servers.” | Partially checkable: static destinations can be counted when parsed as literals; centrality, boundary-device applicability, alert forwarding, effective delivery, and required server count for a given device remain unknown. |

### Versioned NTP surfaces investigated

Upstream versioned schemas/module argument specifications were retrieved
2026-12-30. Stable versions and release dates: Cisco IOS XE Terraform
provider `v1.3.0` (2026-12-11), Cisco NX-OS Terraform provider
`v0.24.2` (2026-12-22),
`cisco.ios v12.0.0` (2026-12-15), `cisco.nxos v14.1.0` (2026-12-16),
and `arista.eos v12.3.0` (2026-09-17).

| Representation | Exact versioned source and exposed properties | Defaults, unknowns, and scope |
|---|---|---|
| Terraform `iosxe_ntp` | Cisco IOS XE `v1.3.0`, [NTP resource schema](https://github.com/CiscoDevNet/terraform-provider-iosxe/blob/v1.3.0/docs/resources/ntp.md): `authenticate`, `authentication_keys` (including `hmac_sha1`, `hmac_sha2_256`, `sha2`, and `md5` fields), `trusted_keys`, `servers`, `peers`, `server_vrfs`, `peer_vrfs`, `master`. | These attributes are optional; no enablement/default for authentication or NTP synchronization is asserted by the query. Missing, null, computed, expression, and unexpanded dynamic values are unknown/not declared, not compliant. |
| Terraform `nxos_ntp` | Cisco NX-OS `v0.24.2`, [NTP resource schema](https://github.com/CiscoDevNet/terraform-provider-nxos/blob/v0.24.2/docs/resources/ntp.md): `admin_state`, `authentication_state`, `authentication_keys`, `servers` map, `master`. Key `authentication_type` choices include `aes128cmac` and `md5`. | Optional declarations; provider/device defaults and effective state are not inferred. A key/authentication type is reported as declared, never labeled approved or validated. |
| Ansible `cisco.ios.ios_ntp_global` / `ios_ntp_global` | `cisco.ios v12.0.0`, [versioned module source](https://github.com/ansible-collections/cisco.ios/blob/v12.0.0/plugins/modules/ios_ntp_global.py): `config.authenticate`, `authentication_keys`, `trusted_keys`, `servers`, `peers`, and `master`; key alias `key` for `key_id`. | Module state defaults to `merged`; this is not an NTP/authentication default. Only literal task arguments are reported. Task loops, templates, dynamically included task files, and `ios_config`/CLI command strings are not expanded. |
| Ansible `cisco.nxos.nxos_ntp_global` / `nxos_ntp_global` | `cisco.nxos v14.1.0`, [versioned module source](https://github.com/ansible-collections/cisco.nxos/blob/v14.1.0/plugins/modules/nxos_ntp_global.py): `config.authenticate`, `authentication_keys`, `trusted_keys`, `servers`, `peers`, and `master`; `vrf` alias `use_vrf`. | Module state defaults to `merged`; `running_config` is parsed only when explicitly supplied with `state: parsed`. No runtime device interaction is performed by KICS. |
| Ansible `arista.eos.eos_ntp_global` / `eos_ntp_global` | `arista.eos v12.3.0`, [versioned module source](https://github.com/ansible-collections/arista.eos/blob/v12.3.0/plugins/modules/eos_ntp_global.py): `config.authenticate.enable`, `authentication_keys.algorithm`, `trusted_key`, and `servers`. | Authentication algorithm choices are `md5` and `sha1` in this versioned module. The query will expose declarations, not treat either choice as a compliant/FIPS-validated mechanism. State defaults to `merged`; the configured server identity is not evidence that it is an approved authority. |

### Versioned remote-log destination surfaces investigated

| Representation | Exact versioned source and exposed properties | Defaults, unknowns, and scope |
|---|---|---|
| Terraform `iosxe_logging` | Cisco IOS XE provider `v1.3.0`, [logging resource schema](https://github.com/CiscoDevNet/terraform-provider-iosxe/blob/v1.3.0/docs/resources/logging.md): IPv4/IPv6 host and VRF host collections, plus transport-specific host collections. | Optional declarations; destination addresses are counted only when statically represented. Query does not infer a remote endpoint is a central log server or that it receives audit records. |
| Terraform `nxos_logging` | Cisco NX-OS provider `v0.24.2`, [logging resource schema](https://github.com/CiscoDevNet/terraform-provider-nxos/blob/v0.24.2/docs/resources/logging.md): `remote_destinations` map with host keys and `admin_state`, `transport`, and TLS-related options. | Optional map; unknown/computed entries are not treated as absent. `admin_state` is only a declaration, not proof of operational delivery. |
| Ansible `cisco.ios.ios_logging_global` / `ios_logging_global` | `cisco.ios v12.0.0`, [versioned module source](https://github.com/ansible-collections/cisco.ios/blob/v12.0.0/plugins/modules/ios_logging_global.py): `config.hosts` list with `host`/`hostname` alias, transport, TCP/UDP ports, and VRF. | `state` defaults to `merged`; no default host is asserted. `config.running_config`/`state: parsed` has distinct source semantics; only visible task arguments are inspected. |
| Ansible `cisco.nxos.nxos_logging_global` / `nxos_logging_global` | `cisco.nxos v14.1.0`, [versioned module source](https://github.com/ansible-collections/cisco.nxos/blob/v14.1.0/plugins/modules/nxos_logging_global.py): `config.hosts` list with `host`; remote logging forwarding is explicitly described by the module. | `state` defaults to `merged`; no server count or device-boundary inference is made from the task name or configuration. |
| Ansible `arista.eos.eos_logging_global` / `eos_logging_global` | `arista.eos v12.3.0`, [versioned module source](https://github.com/ansible-collections/arista.eos/blob/v12.3.0/plugins/modules/eos_logging_global.py): `config.hosts` and nested `config.vrfs[*].hosts`, with `name` and documented host port default 514. | The explicit module default port 514 is not used as evidence of centrality, auditing scope, approval, or successful forwarding. Lists and dynamic task expansion are not resolved. |

## Third source/schema batch: SNMP authentication (V-202111)

Source rule `SV-202111r961506_rule` (rule revision `r961506`), SRG requirement
`SRG-APP-000395-NDM-000310`, Medium severity. Requirement: **The network
device must be configured to authenticate SNMP messages using a FIPS-validated
Keyed-Hash Message Authentication Code (HMAC).** Official check: “Review the
network device configuration to verify SNMP messages are authenticated using
a FIPS-validated Keyed-Hash Message Authentication Code (HMAC). If the
network device is not configured to authenticate SNMP messages using a
FIPS-validated HMAC, this is a finding.” Official fix: “Configure the network
device to authenticate SNMP messages using a FIPS-validated Keyed-Hash Message
Authentication Code (HMAC).”

Versioned authoritative provider/module schema sources were checked on
2026-12-31. Candidate release versions: Cisco IOS XE provider `v1.3.0`
(2026-12-11), NX-OS provider `v0.24.2` (2026-12-22), `cisco.ios v12.0.0`
(2026-12-15), `cisco.nxos v14.1.0` (2026-12-16), `arista.eos v12.3.0`
(2026-09-17), `junipernetworks.junos v11.0.0` (2025-08-19), and
`vyos.vyos v6.2.0` (2026-10-27).

| IaC representation | Exact versioned source and exposed properties | Defaults, unknowns, and scope |
|---|---|---|
| Terraform `iosxe_snmp_server` | IOS XE `v1.3.0`, [resource schema](https://github.com/CiscoDevNet/terraform-provider-iosxe/blob/v1.3.0/docs/resources/snmp_server.md): nested `users[*].v3_auth_algorithm` (`md5`, `sha`) and `v3_auth_sha2` (`256`, `384`, `512`). | Optional nested attributes; no default authentication algorithm is asserted. Password fields are never returned in findings. Explicit algorithm declarations are not claims of FIPS validation. Implemented by [Terraform query](../queries/terraform/cisco/ndm_snmp_hmac_review/query.rego). |
| Terraform `nxos_snmp` | NX-OS `v0.24.2`, [resource schema](https://github.com/CiscoDevNet/terraform-provider-nxos/blob/v0.24.2/docs/resources/snmp.md): `local_users` map with `authentication_type` choices `no`, `md5`, `sha`, and SHA-2 values through `sha-512`. | Optional map; auth type may be missing, null, expression/computed or unknown. The query will not expose passwords or infer device/runtime state. Implemented by the same Terraform query. |
| Ansible `cisco.ios.ios_snmp_server` / `ios_snmp_server` | `cisco.ios v12.0.0`, [versioned module source](https://github.com/ansible-collections/cisco.ios/blob/v12.0.0/plugins/modules/ios_snmp_server.py): `config.users[*].authentication.algorithm` (`md5`, `sha`, `sha-2`) and `auth_option` (including SHA-2 sizes). | `state` defaults to `merged`; it is not an authentication default. Only literal user arguments are parsed; command strings and dynamic task/role expansion are not inspected. |
| Ansible `cisco.nxos.nxos_snmp_server` / `nxos_snmp_server` | `cisco.nxos v14.1.0`, [versioned module source](https://github.com/ansible-collections/cisco.nxos/blob/v14.1.0/plugins/modules/nxos_snmp_server.py): `config.users.auth[*].authentication.algorithm` choices `md5`, `sha`, `sha-256`. | `state` defaults to `merged`; password and localized key values are not output. The module notes gathered/after values can lag after trap changes; no operational result is inferred. |
| Ansible `arista.eos.eos_snmp_server` / `eos_snmp_server` | `arista.eos v12.3.0`, [versioned module source](https://github.com/ansible-collections/arista.eos/blob/v12.3.0/plugins/modules/eos_snmp_server.py): `config.users[*].auth.algorithm` or `localized.algorithm`; both are strings. | The module does not enumerate algorithm choices in its argument spec; unknown/string values are reported only as declarations, not validated or approved algorithms. |
| Ansible `junipernetworks.junos.junos_snmp_server` / `junos_snmp_server` | `junipernetworks.junos v11.0.0`, [versioned module source](https://github.com/ansible-collections/junipernetworks.junos/blob/v11.0.0/plugins/modules/junos_snmp_server.py): `config.usm.local_engine.users[*].authentication_md5` and `authentication_sha`; module has separate `authentication_none`. | The finding reports only field presence; key/password values are never output. Presence does not prove FIPS validation or effective access. |
| Ansible `vyos.vyos.vyos_snmp_server` / `vyos_snmp_server` | `vyos.vyos v6.2.0`, [versioned module source](https://github.com/vyos/vyos.vyos/blob/6.2.0/plugins/modules/vyos_snmp_server.py): `config.trap_target.users[*].authentication.type` choices `md5`, `sha`. | This is specifically a trap-target user path, not evidence that all inbound SNMP message users are configured. It is reported as a narrow declaration review only; values do not establish FIPS validation. |

The [Terraform query](../queries/terraform/cisco/ndm_snmp_hmac_review/query.rego),
[Ansible query](../queries/ansible/cisco/ndm_snmp_hmac_review/query.rego), and
[fixture runner](../tests/test_ndm_snmp_hmac.py) implement partial INFO review
signals. The predicates report per-user literal algorithm fields when parsed,
and report null/template/expression or unsupported collections as unknown.
Terraform dynamic blocks and Ansible loops are not expanded and are explicitly
disclosed as analysis limitations. Fixtures cover missing/null/expression/
dynamic cases, multiple users/tasks, FQCN and short module aliases, unrelated
generic CLI tasks, and exact file/line/search-key attribution. Secret fields
are excluded; Junos authentication-key fields are presence-only. A declared authentication algorithm
does not identify the validated cryptographic module, FIPS certificate or
operating mode; source acceptance, effective SNMP version/users, product
applicability and deployed state remain external evidence. Missing/null/
expression user lists are unknown, not compliant. User loops and dynamically
included tasks are not expanded. The checked PAN-OS Terraform resource list
contains `snmptrap_profile` but no SNMPv3 local-user authentication resource;
other Terraform providers and module families remain unassessed.

For NTP, the implemented signals expose authentication
and server/peer declarations without asserting cryptographic acceptability or
clock synchronization. For remote logs, they expose literal destination
declarations/counts without asserting audit content, central-server status,
delivery, or boundary-device applicability.

## Implemented INFO review: invalid-logon throttling (V-202019)

Source rule `SV-202019r960840_rule` (rule revision `r960840`), SRG
requirement `SRG-APP-000065-NDM-000214`, Medium severity. Requirement:
**The network device must be configured to enforce the limit of three
consecutive invalid logon attempts, after which time it must block any login
attempt for 15 minutes.** Official check: “Review the device configuration to
verify that it enforces the limit of three consecutive invalid logon
attempts. If the device is not configured to enforce the limit of three
consecutive invalid logon attempts, this is a finding.” Official fix:
“Configure the network device to enforce the limit of three consecutive
invalid logon attempts during a 15-minute time period.”

Terraform candidate verified 2026-12-31: Cisco IOS XE provider `v1.3.0`
(released 2026-12-11), [versioned `iosxe_aaa` schema](https://github.com/CiscoDevNet/terraform-provider-iosxe/blob/v1.3.0/docs/resources/aaa.md).
Optional numeric `local_authentication_max_fail_attempts` has documented range
1–65535 and is described as the maximum failed attempts to lock the user. No
default is documented. This makes the declared attempt threshold observable,
but the schema exposes no 15-minute lockout-duration property. Null,
computed/expression and dynamic values are unknown/unexpanded; the attempted
limit is not the time window or lock duration. A review signal may report the
literal threshold only and cannot establish effective lockout behavior.

Ansible candidate review: `cisco.ios v12.0.0` (released 2026-12-15;
retrieved 2026-12-31) was checked using its
[versioned module directory](https://github.com/ansible-collections/cisco.ios/tree/v12.0.0/plugins/modules)
and direct versioned paths for `ios_aaa`, `ios_aaa_accounting` and `ios_login`;
the dedicated paths returned 404 and the inspected collection has the generic
`ios_config` module rather than a verified structured lockout property.
Literal CLI strings and templates are not parsed as effective lockout
configuration. Other Ansible collections/providers remain unassessed. The
The [Terraform query](../queries/terraform/cisco/ndm_invalid_logon_attempt_threshold_review/query.rego)
and [fixture runner](../tests/test_ndm_invalid_logon_lockout.py) report only
the declared threshold as an INFO signal. The 15-minute duration and all
Ansible lockout representations remain uncovered.

## Source-verified account lifecycle audit controls (V-202013–V-202016)

The official check and fix text for these four separate controls was read from
the hash-verified V5R5 XCCDF. Each source location is the XCCDF filename
`U_NDM_SRG_V5R5_Manual-xccdf.xml` plus the `Rule` ID shown below.

| Control, rule and requirement | Official check and fix | Classification and static assessment |
|---|---|---|
| V-202013; `SV-202013r960777_rule`; `SRG-APP-000026-NDM-000208`; Medium. **The network device must automatically audit account creation.** | Check: “Review the network device configuration to determine if it automatically audits account creation or is configured to use an authentication server which would perform this function. If account creation is not automatically audited, this is a finding.” Fix: “Configure the network device or its associated authentication server to automatically audit the creation of accounts.” | Partially checkable, no query yet. IOS XE `iosxe_aaa_accounting` has generic accounting-list declarations, but no verified field that selects account-creation events. The associated server's audit configuration and actual event records are external evidence. |
| V-202014; `SV-202014r960780_rule`; `SRG-APP-000027-NDM-000209`; Medium. **The network device must automatically audit account modification.** | Check: “Check the network device to determine if account modification actions are automatically audited. This requirement may be verified by demonstration, configuration review, or validated test results. This requirement may be met through use of a properly configured authentication server if the device is configured to use the authentication server. If account modification is not automatically audited, this is a finding.” Fix: “Configure the network device or its associated authentication server to automatically audit the modification of accounts.” | Partially checkable, no query yet. The reviewed IOS XE accounting schema does not expose a verified account-modification event selector; device behavior, authentication-server audit configuration and records are not visible in parsed IaC. |
| V-202015; `SV-202015r960783_rule`; `SRG-APP-000028-NDM-000210`; Medium. **The network device must automatically audit account disabling actions.** | Check: “Check the network device to determine if account disabling actions are automatically audited. This requirement may be verified by demonstration, configuration review, or validated test results. This requirement may be met through use of a properly configured authentication server if the device is configured to use the authentication server. If account disabling actions are not audited, this is a finding.” Fix: “Configure the network device or its associated authentication server to automatically audit the disabling of accounts.” | Partially checkable, no query yet. No account-disabling event selector was verified in the reviewed IOS XE accounting schema; device behavior and associated authentication-server audit evidence remain external. |
| V-202016; `SV-202016r960786_rule`; `SRG-APP-000029-NDM-000211`; Medium. **The network device must automatically audit account removal actions.** | Check: “Check the network device to determine if account removal actions are automatically audited. This requirement may be verified by demonstration, configuration review, or validated test results. This requirement may be met through use of a properly configured authentication server if the device is configured to use the authentication server. If account removal actions are not automatically audited, this is a finding.” Fix: “Configure the network device or its associated authentication server to automatically audit the removal of accounts.” | Partially checkable, no query yet. No account-removal event selector was verified in the reviewed IOS XE accounting schema; device behavior and associated authentication-server audit evidence remain external. |

Schema candidate reviewed: IOS XE provider `v1.3.0` (released 2026-12-11),
[versioned `iosxe_aaa_accounting` schema](https://github.com/CiscoDevNet/terraform-provider-iosxe/blob/v1.3.0/docs/resources/aaa_accounting.md),
retrieved 2026-12-31. It exposes optional `identities`, `execs`,
`connections`, `commands`, and named accounting-list/group properties.
These are not treated as controls for the four account lifecycle events
without a provider/platform schema or authoritative source linking those
fields to account creation, modification, disabling, or removal. Cisco IOS XE
[AAA accounting documentation](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9200/software/release/17-16/configuration_guide/sec/b_1716_sec_9200_cg/configuring_accounting.html)
describes AAA accounting as recording user activity/services to
TACACS+/RADIUS servers, but does not establish that the specific account
lifecycle events are generated by these declarations. Generic CLI text,
external authentication-server policy, validated behavior and records remain
unobservable. The NX-OS AAA server modules inspected for V-202132 expose
server configuration, not these event selectors. Other platform/provider
representations remain unassessed.

## Fourth source/schema investigation: authentication servers (V-202132)

Source rule `SV-202132r1137887_rule` (rule revision `r1137887`), SRG
requirement `SRG-APP-000516-NDM-000336`, High severity. Requirement: **The
network device must be configured to use at least one authentication server
for the purpose of authenticating users prior to granting administrative
access. For boundary devices, two authentication servers are required.**
Official check: “Review the network device configuration to verify that the
device is configured to use at least one authentication server as a primary
source for authentication. For boundary devices, verify that the device is
configured to use at least two authentication servers for authentication. If
the network device is not configured to use at least one authentication server
for the purpose of authenticating users prior to granting administrative
access, this is a finding. If the network boundary device is not configured to
use at least two authentication servers for the purpose of authenticating
users prior to granting administrative access, this is a finding.” Official
fix: “1. Configure the network device to use at least one authentication
server or configure the network boundary device to use at least two
authentication servers. 2. Configure the authentication order to use the
authentication servers as primary source for authentication. 3. Configure all
network connections associated with a device management to use the
authentication servers for the purpose of login authentication.”

Versioned schema evidence checked 2026-12-31:

| IaC representation | Stable version and exact schema source | Observable fields and limits |
|---|---|---|
| Terraform `iosxe_aaa_authentication` | Cisco IOS XE provider `v1.3.0`, released 2026-12-11, [versioned resource schema](https://github.com/CiscoDevNet/terraform-provider-iosxe/blob/v1.3.0/docs/resources/aaa_authentication.md). | Optional `logins` list with required `name` and optional `a1_group` (“Use Server-group”), `a1_local`, and `a1_none`. A literal `a1_group` is a declared primary method-list group reference only. The schema does not prove that the group contains a server, that the list is applied to every management line, or that authentication succeeds. Null, computed, expression and dynamic values remain unknown/unexpanded. |
| Ansible `cisco.nxos.nxos_aaa_server_host` / `nxos_aaa_server_host` | `cisco.nxos v14.1.0`, released 2026-12-16, [versioned module documentation](https://github.com/ansible-collections/cisco.nxos/blob/v14.1.0/docs/cisco.nxos.nxos_aaa_server_host_module.rst). | Required `server_type` (`radius` or `tacacs`) and `address`; optional `state` defaults to `present`. A task declares a server host configuration, not that it is selected as a primary authentication method or applied to management lines. Shared `key` is intentionally excluded from findings. Ansible loops and dynamically included task files are not expanded. |

The [Terraform query](../queries/terraform/cisco/ndm_aaa_primary_authentication_review/query.rego)
and [Ansible query](../queries/ansible/cisco/ndm_aaa_server_host_review/query.rego)
implement only partial INFO review signals. The IOS XE login method list and
NX-OS server host declarations are separate facts; the queries do not join
them, infer a common device, count actual group members, infer boundary-device
status, or assert effective authentication. The NX-OS Terraform provider
`v0.24.2` resource documentation index was inspected and contains no AAA
resource; additional provider families and any other structured authentication
modules remain candidates for investigation. The Ansible NX-OS global
`nxos_aaa_server` module documents server-wide timeout/deadtime/directed
request and global key configuration, but not method-list order; those fields
are not a primary-authentication mapping. Isolated fixture tests confirm the
Terraform and Ansible parser shapes, unknown/null/template handling,
dynamic/loop limitations, aliases, unrelated CLI-task exclusion, and exact
file/line/search-key results. Shared-secret values are withheld from findings.

## Source/schema assessment: individual-before-shared authentication (V-202054)

Source rule `SV-202054r984091_rule` (revision `r984091`), SRG
`SRG-APP-000153-NDM-000249`, Medium severity. The official title is: **The
network device must be configured to authenticate each administrator prior to
authorizing privileges based on assignment of group or role.** Source location:
`U_NDM_SRG_V5R5_Manual-xccdf.xml#Rule[@id='SV-202054r984091_rule']`.
The check says: “Determine if the network device ensures that administrators
are authenticated with an individual authenticator prior to using a group
authenticator. This requirement may be verified by demonstration, configuration
review, or validated test results. If the network device does not authenticate
administrators with an individual authenticator prior to using a group
authenticator, this is a finding.” The fix says: “Configure the network device
to ensure administrators are authenticated with an individual authenticator
prior to using a group authenticator.”

The official discussion defines a “group authenticator” as a shared account
or another authentication method that lets multiple uniquely identified
individuals access the device through one account. This is not an AAA server
group. The IOS XE `iosxe_aaa_authentication` v1.3.0 `a1_group`/`a2_group`
method-list fields describe AAA server-group method references, not use of a
shared administrator account. IOS XE `iosxe_username` and Ansible
`cisco.ios.ios_user` expose individual username/role declarations, but do not
establish that credentials are unique in practice, that a shared account is
configured or used, or that individual authentication precedes its use.
Versioned schema references are the
[IOS XE AAA authentication resource](https://github.com/CiscoDevNet/terraform-provider-iosxe/blob/v1.3.0/docs/resources/aaa_authentication.md),
[IOS XE username resource](https://github.com/CiscoDevNet/terraform-provider-iosxe/blob/v1.3.0/docs/resources/username.md),
and [cisco.ios v12.0.0 user module](https://github.com/ansible-collections/cisco.ios/blob/v12.0.0/docs/cisco.ios.ios_user_module.rst);
checked 2026-12-31. Neither the inspected schema fields nor KICS-parsed
resource/task shapes encode the requirement's shared-account workflow. Generic
CLI commands, templates, credential distribution, device demonstration and
validated runtime results are not observable. No query is justified by these
representations; additional vendor schemas remain unassessed.

## Source/schema assessment: replay-resistant privileged authentication (V-202055)

Source rule `SV-202055r960993_rule` (revision `r960993`), SRG
`SRG-APP-000156-NDM-000250`, Medium severity. Requirement: **The network
device must implement replay-resistant authentication mechanisms for network
access to privileged accounts.** Source location:
`U_NDM_SRG_V5R5_Manual-xccdf.xml#Rule[@id='SV-202055r960993_rule']`.
The official discussion defines replay resistance as making successful
authentication impractical by recording and replaying a previous message, and
lists nonces/challenges (including TLS), time-synchronous authenticators, and
challenge-response one-time authenticators. Official check: “Determine if the
network device implements replay-resistant authentication mechanisms for
network access to privileged accounts. This requirement may be verified by
demonstration, configuration review, or validated test results. This
requirement may be met through use of a properly configured authentication
server if the device is configured to use the authentication server. If the
network device does not implement replay-resistant authentication mechanisms
for network access to privileged accounts, this is a finding.” Official fix:
“Configure the network device to implement replay-resistant authentication
mechanisms for network access to privileged accounts.”

Versioned schema evidence checked 2026-12-31: IOS XE provider `v1.3.0`
(released 2026-12-11) and `cisco.ios v12.0.0` (released 2026-12-15).
[`iosxe_aaa_authentication`](https://github.com/CiscoDevNet/terraform-provider-iosxe/blob/v1.3.0/docs/resources/aaa_authentication.md)
exposes ordered login methods such as server-group, local, enable, line and no
authentication; it does not expose a replay-resistant authentication mechanism
or establish server protocol/session behavior. The
[`iosxe_username`](https://github.com/CiscoDevNet/terraform-provider-iosxe/blob/v1.3.0/docs/resources/username.md)
schema exposes user/password/secret declarations, not replay-resistant
protocol properties. Ansible `cisco.ios.ios_user` v12.0.0 exposes local user
and password/hash declarations
([versioned module docs](https://github.com/ansible-collections/cisco.ios/blob/v12.0.0/docs/cisco.ios.ios_user_module.rst));
these do not establish protection against replay or effective privileged
access paths. No query was selected from these mappings. Other vendor
provider/collection schemas, authentication-server configuration, actual
device use, session behavior, credential workflows and validated operational
evidence remain unassessed or external; generic CLI commands and templates are
not parsed as mechanism semantics.

## Candidate discovery and remaining gaps

The NDM SRG is vendor-neutral. No vendor, model, operating system, device
identity, or device configuration inventory is declared in this repository.
The mapping therefore targets only explicitly identified, documented module
or resource types; it never infers device identity from a generic task name.
The latest network-device Terraform provider releases checked on 2026-12-30
include Cisco IOS XE `v1.3.0`, Cisco NX-OS `v0.24.2`, and Palo Alto Networks
PAN-OS `v2.0.15`. Cisco IOS XE has a documented `iosxe_banner` resource;
the inspected NX-OS and PAN-OS provider resource trees contain no banner
resource. Other Terraform providers and all non-banner resources remain
unassessed.

| Guide/control | Terraform | Ansible | Status |
|---|---|---|---|
| NDM V5R5, V-202017 | Cisco IOS XE `iosxe_username.privilege` | Cisco IOS `ios_user.privilege`, `view`/`role` | Implemented informational review; aggregate entries and AAA delegation remain unresolved. |
| NDM V5R5, V-202020 | Cisco IOS XE `iosxe_banner.login_banner` | IOS `ios_banner`, EOS `eos_banner`, Junos `junos_banner`, VyOS `vyos_banner` pre-access settings | Implemented informational review; not a compliance determination. |
| NDM V5R5, V-202021 | No matching property verified | Banner modules expose no acknowledgment/session behavior property | Manual/runtime; no query. |
| NDM V5R5, V-202111 | IOS XE `iosxe_snmp_server` and NX-OS `nxos_snmp` | IOS, NX-OS, EOS, Junos and VyOS SNMP server modules | Implemented INFO declaration review; no FIPS-validation claim. VyOS path is trap-target-specific. |
| NDM V5R5, V-202112 | IOS XE `iosxe_ntp` and NX-OS `nxos_ntp` | IOS `ios_ntp_global`, NX-OS `nxos_ntp_global`, EOS `eos_ntp_global` | Implemented INFO declaration review; no cryptographic approval or effective-authentication claim. |
| NDM V5R5, V-264307 / V-264308 | IOS XE and NX-OS NTP resources | IOS, NX-OS, EOS NTP modules | Implemented INFO declaration review; clock synchronization, authoritative source and frequency remain unobservable. |
| NDM V5R5, V-202127 / V-213467 | IOS XE and NX-OS logging resources | IOS, NX-OS, EOS logging modules | Implemented INFO declaration/count review; audit forwarding, centrality, boundary applicability and delivery remain unobservable. |
| NDM V5R5, V-202132 | IOS XE `iosxe_aaa_authentication.logins[*].a1_group` | NX-OS `nxos_aaa_server_host` `server_type`/`address` | Implemented INFO review; method-list group names and host declarations do not establish active authentication, group membership, or boundary-device applicability. |
| NDM V5R5, V-202019 | IOS XE `iosxe_aaa.local_authentication_max_fail_attempts` | No verified structured IOS lockout property; other collections not assessed | Implemented INFO review of attempt count only. No declared 15-minute lockout-duration property is available in this resource. |
| NDM V5R5, V-202054 | IOS XE `iosxe_aaa_authentication` server-group methods and `iosxe_username` users are not the shared-account workflow defined by the control | IOS `ios_user` declares users/roles but not credential uniqueness or authentication sequence; generic CLI remains unparsed | Assessed; no verified structured property for individual authentication before a shared account. Demonstration, credential-sharing practice and effective behavior remain manual/runtime. |
| NDM V5R5, V-202055 | IOS XE AAA method-list and username/password schemas do not encode replay-resistant auth semantics | IOS user module exposes local user/password declarations only; other collections not assessed | Assessed candidate rejected; no verified mechanism property. Authentication-server settings/use and operational evidence remain external; representation coverage incomplete. |
| NDM V5R5, 82 other controls | Not assessed | Not assessed | Unverified; representation coverage incomplete. |

The exact KICS finding assertions and fixtures are in
[`test_ndm_pre_access_banner.py`](../tests/test_ndm_pre_access_banner.py)
and the query directories, including
[`test_ndm_ntp_configuration.py`](../tests/test_ndm_ntp_configuration.py)
and
[`test_ndm_remote_log_destinations.py`](../tests/test_ndm_remote_log_destinations.py).
V-202111 fixtures and exact result checks are in
[`test_ndm_snmp_hmac.py`](../tests/test_ndm_snmp_hmac.py).
V-202132 fixtures and exact result checks are in
[`test_ndm_aaa_authentication.py`](../tests/test_ndm_aaa_authentication.py).
V-202019 fixtures and exact result checks are in
[`test_ndm_invalid_logon_lockout.py`](../tests/test_ndm_invalid_logon_lockout.py).
Pinned KICS v2.2.3 payload inspection confirmed that structured IOS/NX-OS/EOS
Ansible task arguments and EOS VRF-nested log hosts are visible. Literal,
missing, null, expression/template, empty-list, multiple-resource/task,
short/FQCN module aliases, dynamic Terraform blocks, task loops, and unrelated
raw CLI task cases are exercised. Dynamic Terraform blocks are not expanded;
task loops are reported as unexpanded; raw CLI task text is not matched.
Terraform and Ansible scans are separate. The full custom-query-tree runner
checks each new query ID and its fixture findings.

### Test results

* Image identity/version: passed; Linux AMD64 pinned digest
  `8ddc9955...e020f816`, executable reports KICS `v2.2.3`.
* Isolated V-202020 fixtures: passed; Terraform 3 files / 5 expected
  informational findings and Ansible 3 files / 8 expected findings. Isolated
  V-202017 fixtures: passed; Terraform 3 files / 6 findings and Ansible
  3 files / 4 findings. Tests
  assert exact query ID, severity, message, search key, file and line,
  positive fixture result JSON, plus zero parse and query-execution failures.
* Isolated V-202112/V-264307/V-264308 fixtures: passed; Terraform 3 files /
  6 findings and Ansible 3 files / 6 findings. Isolated V-202127/V-213467
  fixtures: passed; Terraform 3 files / 7 findings and Ansible 3 files / 6
  findings. Tests assert exact query IDs, messages, search keys, file/line
  attribution, expected positive result JSON, and zero parse/execution errors.
* Isolated V-202111 fixtures: passed; Terraform 2 parsed files / 7 findings
  and Ansible 2 parsed files / 9 findings. Exact IDs, INFO severity, message,
  search key, file/line, positive-result JSON and no-secret-leakage are
  asserted; parse and query-execution failures are zero.
* Isolated V-202132 fixtures: passed; Terraform 2 parsed files / 5 findings
  and Ansible 2 parsed files / 6 findings, with exact IDs, messages, file/line
  attribution, search keys, expected positive results and no secret leakage.
  Parse/query failures are zero.
* Isolated V-202019 fixtures: passed; Terraform 2 parsed files / 6 findings,
  exact IDs/messages/search keys/line attribution and positive result JSON;
  parse/query failures are zero.
* Full custom-query-tree scans: passed; Terraform 321 files / 42 queries /
  520 findings, Ansible 181 files / 34 queries / 542 findings. Both reports
  have zero parse failures and zero query-execution failures. The full-tree
  test checks exact NDM result tuples for all included query IDs.
* All 76 repository query IDs and description IDs are unique. New SNMP, AAA,
  and invalid-logon IDs were checked against all bundled KICS metadata in the
  pinned image; no collision was found.

`tests/test_ndm_pre_access_banner.py` is included automatically in the
existing CI isolated-fixture loop. The workflow retains complete Terraform
and Ansible JSON reports as artifacts and fails on scanner, parsing,
execution, or report-production failures; informational findings do not fail
the evaluation gate.

## Remaining work to resume

Continue control-by-control from the remaining 90 unassessed inventory rows. For each,
read the official XCCDF check/fix text, identify candidate versioned
vendor-specific Ansible collections and Terraform providers, verify exact
module/resource properties and defaults, inspect KICS v2.2.3's actual parsed
shape, and implement/test only defensible observations. Record source URLs,
retrieval dates, unknown and dynamic handling, unsupported/device-specific
representations, and what cannot be observed. In particular, review account
and authentication policy, auditing/logging, session controls, cryptography,
time/NTP, SNMP, access lists, backup, software/firmware, and device
applicability candidates without treating command strings, templates,
organizational approvals, or effective state as statically known.
