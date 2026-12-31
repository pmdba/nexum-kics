# Red Hat Enterprise Linux 9 STIG V2R10 coverage

Assessment date: 2026-12-30.

## Source and enumeration

The primary source is the Cyber Exchange STIG downloads catalog,
https://www.cyber.mil/stigs/downloads, and its official archive:
[RHEL 9 V2R10 STIG ZIP](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_RHEL_9_V2R10_STIG.zip).
The archive was retrieved on 2026-12-30. Its SHA-256 is
`a9a212444ac39060c6d6ecd3d8113c4e51ce4094ce50f760aaec792945c3d111`.
The embedded
`U_RHEL_9_V2R10_Manual_STIG/U_RHEL_9_STIG_V2R10_Manual-xccdf.xml`
has SHA-256
`3fcb716d5ca2bf539460b7baca42c1a6a65e1faff619737b1e88ffb25db87541`.
The benchmark status date is 2026-09-29. The archive release label is
Release 10, Benchmark Date 30 Sep 2026. All 445 Rules were enumerated and
reconciled by rule ID, version, severity and title. Exact XCCDF descriptions,
check text, fix text and `Rule` XPath are retained in the
[source inventory](rhel-9-stig-inventory.csv). There is no provisional-source
qualification: the official archive was obtained and used.

The general inventory's 322 partially checkable and 123 manual/runtime labels
are source-level candidate classifications, not verified IaC mappings. No
control is classified as fully statically checkable. Representation coverage
remains incomplete until each applicable Terraform provider/resource and
Ansible module/property candidate is assessed; status by control is tracked
separately in the [mapping ledger](rhel-9-stig-mapping.csv).

## Tooling and target identity

Scans use the repository-pinned
`checkmarx/kics@sha256:8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816`.
Image inspection confirmed Linux AMD64 and executable version
`v2.2.3`. Isolated Terraform and Ansible scans use separate parser types and
the KICS v2.2.3 CLI/report contract documented in the repository's existing
test runner. Findings are INFO review signals; CI fails on scanner, parser,
query execution or report-production errors, not on findings.

Terraform resources with opaque image identifiers, image names, metadata,
user data or provisioner commands do not prove the guest is RHEL 9 or that
commands are effective. Ansible task names, inventory group names and
asserted facts are not host identity. A task may be considered for an
RHEL-specific review only when its parsed task itself has an explicit,
literal `when` guard for Red Hat distribution and major version 9. That guard
is a declared condition, not evidence that a play ran or that its variable
cannot be overridden.

## Versioned schema and implemented Ansible review batches

The candidate module schemas are the official `ansible.builtin` documentation
for `ansible-core` 2.20, retrieved 2026-12-30:

* [`service`](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/service_module.html):
  `name` is required; `state` supports `started`/`stopped`; `enabled` is an
  optional boolean. The module is a proxy for OS service managers and is not
  proof of runtime state.
* [`systemd_service`](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/systemd_service_module.html):
  `name`, `state`, `enabled`, and `masked` describe unit declarations;
  `systemd` is a documented backward-compatible alias.
* [`copy`](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/copy_module.html):
  `dest` and literal `content` can declare file content; templated content is
  not statically expanded.
* [`lineinfile`](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/lineinfile_module.html):
  `path`/`dest` and literal `line` can declare a line; regular expressions,
  handlers, ordering, other tasks and final file state are not resolved.
* For V-257784, the reviewed ansible-core 2.20.12 schemas also include
  [`blockinfile`](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/blockinfile_module.html),
  [`template`](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/template_module.html),
  [`replace`](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/replace_module.html),
  [`assemble`](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/assemble_module.html)
  and
  [`get_url`](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/get_url_module.html).
  The query reports only a declared target and setting; templated, assembled
  and downloaded content is unknown.
* The RHEL 9 systemd directive review also uses
  [`community.general.ini_file`](https://docs.ansible.com/projects/ansible/latest/collections/community/general/ini_file_module.html)
  version 14.1.0, documented defaults `state=present` and `create=true`.
  The versioned upstream module source is
  [tag 14.1.0](https://raw.githubusercontent.com/ansible-collections/community.general/refs/tags/14.1.0/plugins/modules/ini_file.py).
  The official docs and versioned source were retrieved 2026-12-30; the
  mapping ledger records the schema baseline and source URLs.

The release announcement identifies stable `ansible-core` 2.20.12 on
2026-12-01: https://forum.ansible.com/t/new-release-ansible-core-v2-20-12/46861.
The query mapping records this schema baseline; the KICS parser is independent
of an installed Ansible runtime.

| Control | Source requirement (short title) | Candidate surface | State |
|---|---|---|---|
| V-257779 | DoW consent banner must display before CLI logon | RHEL-guarded `copy`, `lineinfile`, `blockinfile`, `template`, `assemble`, `get_url`, `replace` for exact `/etc/issue` target | Implemented partial INFO phrase review; full text, file state, approval and local/remote display remain unverified |
| V-257782 | hardware RNG entropy gatherer service must be active | RHEL-guarded `service` / `systemd_service`, `name=rngd`, `state`, `enabled` | Implemented partial INFO declaration review; runtime active state and FIPS-mode applicability remain unknown |
| V-257783 | systemd-journald service must be enabled/active | RHEL-guarded `service` / `systemd_service`, `name`, `state`, `enabled` | Implemented INFO declaration review |
| V-257784 | systemd Ctrl-Alt-Delete burst action must be disabled | RHEL-guarded file-content modules and `community.general.ini_file` targeting `/etc/systemd/system.conf` or literal drop-ins | Implemented partial INFO declaration review; section context, precedence, effective setting and daemon reload remain unknown |
| V-257785 | x86 Ctrl-Alt-Delete target must be disabled | RHEL-guarded `systemd_service`, `name`, `state`, `enabled`, `masked` | Implemented INFO declaration review; loaded/masked state remains runtime |
| V-257786 | debug-shell service must be disabled and masked | RHEL-guarded `systemd_service`, `name`, `enabled`, `state`, `masked` | Implemented INFO declaration review |
| V-257818 | kdump service must be disabled and masked | RHEL-guarded `systemd_service`, same properties | Implemented INFO declaration review |
| V-257936 | firewalld service must be active | RHEL-guarded `service` / `systemd_service`, service state | Implemented INFO declaration review |
| V-257944 | chronyd service must be enabled/active | RHEL-guarded `service` / `systemd_service`, service state | Implemented INFO declaration review |
| V-258036 | USBGuard service must be active | RHEL-guarded `service` / `systemd_service`, service state | Implemented INFO declaration review; VM applicability remains manual |
| V-258039 | Bluetooth kernel module must be disabled | RHEL-guarded `copy` / `lineinfile` for `/etc/modprobe.d` | Implemented INFO review of literal directives only |

These are distinct source controls even where service properties overlap.
The source's exact check/fix wording and separate per-control implementation
status are in the mapping ledger. Positive declarations do not establish
service state, mask state, task execution, applicability, accepted
exceptions, approved policy, or operating-system compliance. Missing,
null, templated, dynamic, looped or nonliteral values remain unknown or
unmatched and are not treated as compliant. Commands, templates, handlers,
included task files and runtime state remain outside these predicates unless
KICS input explicitly exposes a supported literal configuration.

The package batch maps 30 distinct controls to literal package declarations in
`ansible.builtin.dnf`, its `yum` alias, and generic `package` tasks. It reviews
the source-required present/absent direction without inferring installed
packages or removal of dependencies. The ledger records every control,
package, property and schema reference separately.

V-257782 maps the `rngd` service through the same verified ansible-core 2.20.12
`service` and `systemd_service` representations. The source check asks whether
`rngd` is active, while the source fix installs `rng-tools` and enables the
service. A package declaration is only a remediation prerequisite and cannot
establish that the service is active, so it remains a documented non-equivalent
surface rather than a second control predicate. The source's FIPS-mode
exception specified for RHEL-09-671010 is not evaluated; applicability remains
unknown.

V-257779's INFO review selects only literal `/etc/issue` targets in guarded
Ansible tasks. For literal `copy.content`, `lineinfile.line`, and
`blockinfile.block`, it counts five short phrase markers copied from the
official check text; this does not establish exact banner wording or effective
file content. `template`, `assemble`, and `get_url` payloads are unknown.
`replace` reports phrase markers in the replacement but not the resulting
file. The official check and fix text differ in spacing around “interests--
not” / “interests -- not”; this source discrepancy is retained rather than
normalized. The query requires manual reconciliation against the approved
notice and cannot establish approval, task execution, local/remote display or
compliance. The `file` module does not declare content; `unarchive` and
`synchronize` do not safely identify the target file.
The V-257981 SSH `Banner` directive review separately reports whether the
declared SSH banner path is `/etc/issue`; it does not inspect that file's
content and is not merged with V-257779. Command/shell writes and Terraform
guest commands remain runtime/unobservable.

The sysctl batch maps 33 controls independently: V-257797–V-257803,
V-257809–V-257811, V-257816, V-257942, and V-257957–V-257977. Its schema
baseline is the official `ansible.posix` 2.2.2 module documentation
(retrieved 2026-12-30) and versioned upstream source tag
[`2.2.2`](https://github.com/ansible-collections/ansible.posix/blob/2.2.2/plugins/modules/sysctl.py).
The module is not part of `ansible-core`. Verified fields are `name` (alias
`key`), `value` (alias `val`), `state`, `sysctl_file`, `sysctl_set`, and
`reload`. Documented defaults are `state=present`, `sysctl_file=/etc/sysctl.conf`,
`sysctl_set=false`, and `reload=true`. The query reports a recognized key and
its source-fix value as a review signal; it does not compare the literal value
as a compliance predicate. Missing values are labeled not declared; null and
templated values are unknown. Missing defaults are displayed as documentation,
not inferred configuration. Dynamic keys and tasks without the exact literal
RHEL 9 task guard are not selected, and loops are not expanded. Conflicting
files, sysctl precedence, actual kernel values, task execution, reload success,
router role/applicability and approved exceptions remain unobservable.

The SSH batch maps 19 separate literal directives: V-257981–V-257986,
V-257992–V-257996, V-258003–V-258009, and V-258011. It uses versioned
`ansible-core` 2.20.12 schemas for `lineinfile`, `copy`, and `blockinfile`.
The KICS predicate requires an exact `/etc/ssh/sshd_config` path or a literal
file path under `/etc/ssh/sshd_config.d/`, an identifiable directive, and the
same explicit RHEL 9 task guard. It reports differing literal values as
review signals, not violations; regexp-identified missing lines and templated
directive values are reported as not declared/unknown. External `copy.src`
content, unrecognized dynamic directives, Include ordering, merged/effective
sshd configuration and daemon restart are not inferred. For V-257981, the
query reviews the declared `Banner` target only; the approved notice text,
actual target-file content and approval remain external evidence. Ownership
and permissions controls (V-257997–V-258001) are assessed separately below;
other SSH representations remain unassessed.

The account-policy batch maps 14 separate settings: V-258041, V-258054–V-258057,
V-258060, V-258070, V-258102–V-258104, V-258107, V-258109, V-258111 and
V-258112. It reviews `PASS_MAX_DAYS`/`PASS_MIN_DAYS` in `/etc/login.defs`,
faillock options in `/etc/security/faillock.conf`, and password-quality
options in `/etc/security/pwquality.conf` or literal files under
`/etc/security/pwquality.conf.d/`, using the same core 2.20.12
`lineinfile`/`copy`/`blockinfile` schemas. The source fix value is reported as
review context, not a threshold or compliance determination. In particular,
the source's accepted ranges, `authselect` feature activation, PAM wiring,
the approved centralized-account exception for V-258056, precedence across
configuration files, and effective lockout/password behavior are not inferred.
The per-control ledger retains these distinctions.

The SSH file-metadata batch partially maps V-257997 and V-257998 to declared
`owner`/`group` properties for the exact `sshd_config` and
`sshd_config.d` paths, and V-258000/V-258001 to `mode` on only the four
private/public key paths enumerated by the source check. It covers the
versioned `ansible-core` 2.20.12 schemas for `file`, `copy`, `template`,
`assemble`, `get_url`, `lineinfile` and `blockinfile` (official documentation
retrieved 2026-12-30).
`file.path` aliases `dest`/`name`; `lineinfile.path` and `blockinfile.path`
also accept `destfile`; `copy.dest` and `template.dest` are required.
`assemble.dest` and `get_url.dest` are required.
Owner/group defaults can preserve existing ownership when running as root;
mode defaults depend on the existing object or umask. `file.recurse` defaults
false and applies only to directories. Missing metadata stays not declared;
null/templates remain unknown. Key path names are taken from the XCCDF check,
but the query does not prove file identity/existence, effective metadata,
directory recursion completion, or coverage of wildcard/other key files. It
does not infer metadata from source content, rendered templates, task ordering
or runtime state.

The official `unarchive` schema also exposes owner/group/mode, but `dest`
selects an extraction directory and archive members—not an identified SSH
file—so no control-specific target is selected without statically known
archive contents. `ansible.posix.synchronize` 2.2.2 exposes `dest` and
metadata-preservation flags (the official page identifies v2.2.2; the
[versioned upstream schema](https://github.com/ansible-collections/ansible.posix/blob/2.2.2/plugins/modules/synchronize.py)
was retrieved 2026-12-30). Its defaults are `mode=push`, `archive=true`, and
owner/group/perms inherit the archive default. The destination host depends on
push/pull and delegation, while metadata is inherited from the source; target
identity and effective metadata are not safely inferable from a task path
alone. The `unarchive` and `synchronize` schemas were assessed as
representation gaps, not implemented predicates.

V-257999 was assessed separately: `rpm --verify openssh-server` yields runtime
package-file verification results, which no declarative Ansible property
establishes. A literal command task can at most express review intent, not
verification output or effective file state; no result/compliance predicate
is defensible.

V-257784's separate INFO query
`a66c96ae-5135-4d61-8809-9097d4503881` reviews the source-required
`[Manager] CtrlAltDelBurstAction=none` declaration at the main systemd
configuration file or literal drop-in paths. It supports `lineinfile`,
`copy`, `blockinfile`, `template`, `replace`, `assemble`, and `get_url` from
ansible-core 2.20.12 plus `community.general.ini_file` 14.1.0. Its fixtures
exercise all these parser shapes and exact KICS result attribution, including
unknown templated, source-file, downloaded, assembled and replacement values,
null/missing values, unrelated directives, dynamic/wrong paths and unguarded
tasks. `ini_file.values` lists are not expanded. The review does not resolve
INI section context across content modules, drop-in precedence, task ordering,
daemon reload, effective manager state, or task execution. `unarchive` and
`ansible.posix.synchronize` were assessed but not selected because target-file
identity or destination/source metadata cannot be safely established.

## Coverage status and remaining work

* Enumeration is complete for the 445 official XCCDF Rules, including their
  IDs, versions, severities, titles, check/fix text and source locations.
* Terraform representation coverage is incomplete. No provider/resource
  identity that proves RHEL 9 was verified. Opaque image IDs, names, userdata
  and guest commands remain excluded absent a defensible explicit target.
* Ansible representation coverage is incomplete. Eight INFO queries map 111
  distinct controls (10 service/file/configuration, 30 package, 33 sysctl,
  19 SSH directives, 14 account-policy settings, 4 SSH file-metadata
  surfaces, 1 systemd directive)
  through documented module surfaces and exact task-level literal RHEL 9
  guards. Remaining account-lifecycle, audit,
  crypto-policy, firewall, PAM, file metadata, boot and logging controls,
  other SSH settings/representations, alternative modules/collections, and
  all Terraform representations remain unassessed or incomplete. The mapping
  ledger keeps all 445 controls separate and records each status and remaining
  candidate.
* The RHEL review is not a compliance scanner. Effective state, applicability,
  AO/ISSO approval, exceptions, policy frequency, host identity and runtime
  behavior require independent evidence.
* No deployment or command execution against target infrastructure is
  performed. Validation results for implemented batches are recorded below.

## Validation completed

The pinned KICS v2.2.3 isolated sysctl run parsed both fixtures and produced
38 exact INFO findings for query
`5b9d1821-cf2d-47ec-9202-5f696433679a`, with zero parse failures and zero
query-execution failures. Tests assert all 33 mapped control keys, aliases,
missing/null/template values, documented defaults, loops, an intentionally
conflicting literal value, unrelated/dynamic keys, wrong or missing guards,
search keys, messages and task-line attribution.

The isolated SSH run parsed two fixtures and produced 23 exact INFO findings
for query `77f95706-8c06-4b7e-bf2e-4319e197cb82`, with zero parse and
query-execution failures. It asserts all 19 mapped controls across
`lineinfile`, `copy.content`, and `blockinfile`, plus literal mismatch,
missing/templated lines, wrong/missing guards, dynamic/unrelated paths,
external source content and exact line attribution.

The isolated account-policy run parsed two fixtures and produced 18 exact INFO
findings for query `012a421f-0b92-4386-9729-0c58058b0d37`, with zero parse and
query-execution failures. It asserts all 14 mapped controls across
`lineinfile`, `copy.content`, and `blockinfile`, including flag settings,
literal mismatch, missing/templated values, guard/path selection and line
attribution.

The isolated SSH file-metadata run parsed two fixtures and produced 28 exact
INFO findings for query `81e78b8d-ef0d-4ae7-bea5-4b9089dbc7cf`, with zero parse
and query-execution failures. It asserts the four source-control mappings,
exact configuration/key paths across file/copy/template/assemble/get_url/
lineinfile/blockinfile representations, module-specific defaults,
missing/null/template metadata, loops,
dynamic/unrelated/wildcard paths and exact line attribution.

The expanded service review parsed two fixtures and produced 19 exact INFO
findings for query `dc793bb3-8578-4c01-9d9a-94d921238cc0`, including guarded
positive and missing-property review signals for `rngd` under V-257782. It
does not determine the source's FIPS-mode exception or effective service
state.

The isolated V-257779 run parsed two fixtures and produced 16 exact INFO
findings for query `b06c9758-8d28-415b-836e-b10e897f101d`. It tests all seven
reviewed modules, `lineinfile` path aliases, marker counts, unknown content,
loop handling, path/guard selection and exact result attribution, with zero
parser or query failures.

The isolated V-257784 KICS v2.2.3 run parsed both fixtures and produced 13
exact INFO findings for query
`a66c96ae-5135-4d61-8809-9097d4503881`, with zero parse failures and zero
query-execution failures. It asserts exact IDs, messages, search keys and
task-line attribution across all eight module representations.

The full custom-query-tree run passed: Terraform parsed 321 files, loaded 42
queries and reported 520 findings; Ansible parsed 185 files, loaded 36
queries and reported 633 findings. The metadata query's full-tree results
include 50 additional INFO reviews of metadata omissions on the existing SSH
directive fixtures; those exact paths, task lines, control keys and messages
are asserted separately. Both reports had zero failed files and
zero query-execution failures; exact RHEL fixture findings are asserted in
addition to scan status. The source-inventory test validates 445 separate
official control records and all implemented query mappings. Repository query
metadata was checked for duplicate query IDs and description IDs; none were
found. The new V-257779 query and description identifiers were also checked
against all 1,813 metadata files bundled in the pinned KICS image; no
collision was found. The official archive and embedded XCCDF were previously
reconciled by hash and source text as recorded above.
