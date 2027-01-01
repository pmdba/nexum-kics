# Red Hat Enterprise Linux 9 STIG V2R10 coverage

Assessment date: 2026-12-31.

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

The general inventory's 369 partially checkable and 76 manual/runtime labels
are source-level candidate classifications, not verified IaC mappings. No
control is classified as fully statically checkable. Representation coverage
remains incomplete until each applicable Terraform provider/resource and
Ansible module/property candidate is assessed; status by control is tracked
separately in the [mapping ledger](rhel-9-stig-mapping.csv).
Twenty-four controls previously labeled manual/runtime already had
declaration-review queries; their source and mapping classifications were
reconciled to partially checkable. Runtime evidence remains necessary.

### V-258152 audit service review

The official `SV-258152r1268225_rule` (`RHEL-09-653015`) requires the RHEL 9
audit service to be enabled; its check requires `auditd.service` to be active
and running and its fix specifies `systemctl enable --now auditd`. The
ansible-core 2.20 [`service`](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/service_module.html)
and [`systemd_service`](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/systemd_service_module.html)
schemas (retrieved 2026-12-31) expose `name`, `enabled`, and `state`;
`systemd_service` also exposes `masked`, `service`/`unit` name aliases,
and accepts an implied `.service` suffix. No `enabled` or `state` default is
documented. Implemented: the existing literal-RHEL-9-guarded service
review selects both `auditd` and `auditd.service`, reporting declarations and
unknowns rather than judging active state. Fixtures exercise both names,
module and unit-name aliases, missing/null/templates, unrelated services and
guards; existing shared service fixtures cover loops. The service
manager scope, task execution, actual RHEL identity, effective running state,
audit record generation and Terraform guest identity remain external.

### V-257849 automounter service review

The official `SV-257849r1262109_rule` (`RHEL-09-231040`) requires the RHEL 9
file system automounter to be disabled. Its check accepts `masked`, `disabled`
or `not-found` for `autofs`; its fix specifies masking `autofs.service`.
The same ansible-core 2.20 service schemas above support a guarded `autofs`
or `autofs.service` declaration. The implemented review reports declared state, enabled
and masked values or unknowns without inferring actual unit status or whether
the automounter package exists. Fixtures must cover both unit names, absent,
null and template values, aliases, unrelated units and RHEL 9 guards. The
isolated KICS fixture verifies exact results.

### Guarded mount declaration review

The official inventory has separate filesystem controls V-257844–V-257846
and V-257848, fixed-path mount-option controls V-257860–V-257878, and
additional context-dependent home, NFS and removable-media controls. The
V-257847 audit-data path is not necessarily `/var/log/audit`; the source
check uses that path only as an example. Do not select it without evidence
of the configured audit path.

[`ansible.posix.mount` 2.2.2](https://github.com/ansible-collections/ansible.posix/blob/2.2.2/plugins/modules/mount.py)
was the latest stable release checked 2026-12-31. It exposes `path` (`name`
alias), `opts`, `src`, `fstype`, required `state`, optional alternate `fstab`
and `boot`; `present`, `mounted`, `ephemeral`, `remounted`, `unmounted`,
`absent`, and `absent_from_fstab` have different effects. `opts` has no
documented default and can contain credentials. Proposed INFO signals must
not output raw `opts` or `src`; report only relevant option tokens or unknown,
task state and target identity. A literal RHEL 9 task guard and exact known
mount path are candidates, not evidence that the task executes or the mount
is effective. Do not treat an omitted option as a violation, a declared
mount as a separate filesystem, or a bind mount as proof of separation.
Unidentified audit paths, home directories, removable media, templated
paths, inherited conditions, alternate fstab scope, loops and effective
mount state need explicit treatment.

Implemented INFO query `008a69bb-6547-4300-a40c-b09c0b454296` separately maps
V-257844–V-257846 and V-257848 (declared
mounts at the specified paths, not proof of separate filesystems);
V-257850–V-257852 (`/home` declarations, without claiming all home
directories use that path); V-257854–V-257856 (literal `nfs`/`nfs4`
`fstype` only); and V-257860–V-257878 (exact source-named paths and option
declarations). V-257862 retains BIOS and vfat applicability limitations.
Select only the fully qualified `ansible.posix.mount` module with an exact
literal RHEL 9 task guard; short module names are not safe to attribute
without collection resolution. selects a literal fixed path or a literal
NFS filesystem type. Unknown NFS type with no fixed-path match is unselected.
Explicit removal/unmount tasks are reported as such, not as security-option
assertions. Missing/null/template `opts` are unknown, and contradictory
positive and negative options require review. The query does not output raw
`opts`, `src`, task name or arbitrary path. Fixtures test each source mapping,
missing/null, templates, aliases, loops, task states, conflicting options,
unrelated resources and exact task-level attribution. The pinned KICS parser
exposes `ansible.posix.mount` as a task dictionary and preserves its fields,
nulls, and literal guards; its report attributes findings to the module line.
The isolated scan reports 57 exact informational findings with zero parse or
query-execution failures. This leaves removable media identity, alternative
home paths, other modules and unsupported representations unassessed.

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
* For V-257781, the official systemd FAQ states that
  `/etc/systemd/system/default.target` controls the default boot target; it
  was retrieved 2026-12-31 from [systemd.io/FAQ](https://systemd.io/FAQ/).
  The `ansible.builtin.file` schema is the versioned
  [ansible-core 2.20 documentation](https://docs.ansible.com/projects/ansible-core/2.20/collections/ansible/builtin/file_module.html),
  retrieved 2026-12-31. It documents `path` aliases `dest` and `name`,
  `state` defaulting to current state if the path exists or `file` otherwise,
  and `force=false`.
* For V-257792 through V-257796, the RHEL 9 documentation describes the
  `redhat.rhel_system_roles.bootloader` role and its task-level
  `bootloader_settings` input. The versioned upstream role schema at tag 2.3.0
  (released 2026-11-23; latest stable upstream tag observed 2026-12-31)
  documents `kernel: ALL`/`DEFAULT`/specific selectors, `options[].name`,
  `value` and `state`, `bootloader_settings=[]`, and `state=present` by
  default. Its schema forbids null values and requires YAML `on` values to be
  quoted strings. The KICS v2.2.3 parser does not preserve scalar quoting, so
  `pti=on` in role variables is reported unknown even when the parsed value
  looks like a string. The official RHEL 9 procedure is documented at
  [Red Hat RHEL 9 system roles](https://docs.redhat.com/ko/documentation/red_hat_enterprise_linux/9/html/managing_monitoring_and_updating_the_kernel/configuring-the-grub-2-boot-loader-by-using-rhel-system-roles_assembly_managing-kernel-command-line-parameters-with-uki);
  the versioned upstream
  [role README](https://raw.githubusercontent.com/linux-system-roles/bootloader/2.3.0/README.md),
  [defaults](https://raw.githubusercontent.com/linux-system-roles/bootloader/2.3.0/defaults/main.yml),
  [release](https://github.com/linux-system-roles/bootloader/releases/tag/2.3.0)
  and [tag list](https://github.com/linux-system-roles/bootloader/tags) were
  retrieved 2026-12-31. Red Hat advisory
  [RHEA-2026:97602](https://access.redhat.com/errata/RHEA-2026:97602) identifies
  the separately versioned RHEL package `rhel-system-roles-2.4.2-0.1.el9`
  (2026-11-10); package and upstream role version streams are not equated, and
  the advisory does not prove that no newer package exists.
  * For V-257804 through V-257808, the seven file-writer candidates use the
    official versioned `ansible-core` 2.20.12 schemas for `lineinfile`,
    `blockinfile`, `replace`, `copy`, `template`, `assemble`, and `get_url`
    (retrieved 2026-12-31). The additional candidates are
    [`community.general.kernel_blacklist`](https://docs.ansible.com/projects/ansible/latest/collections/community/general/kernel_blacklist_module.html)
    and
    [`community.general.modprobe`](https://docs.ansible.com/projects/ansible/latest/collections/community/general/modprobe_module.html),
    version 14.1.0, whose official documentation and versioned upstream source
    at tag
    [14.1.0](https://github.com/ansible-collections/community.general/tree/14.1.0/plugins/modules)
    were retrieved 2026-12-31. `kernel_blacklist` defaults to
    `state=present` and `/etc/modprobe.d/blacklist-ansible.conf`; its source
    writes a `blacklist` directive only. `modprobe` defaults to `state=present`,
    `persistent=disabled`, and empty `params`; persistent removal comments
    load/options declarations, not the STIG's `install <module> /bin/false`
    or blacklist lines. The mapping ledger records the per-control versions,
    properties, defaults, fixtures and unknown handling.

The release announcement identifies stable `ansible-core` 2.20.12 on
2026-12-01: https://forum.ansible.com/t/new-release-ansible-core-v2-20-12/46861.
The query mapping records this schema baseline; the KICS parser is independent
of an installed Ansible runtime.

| Control | Source requirement (short title) | Candidate surface | State |
|---|---|---|---|
| V-257778 | RHEL 9 vendor packaged system security patches and updates must be installed and up to date | RHEL-guarded `dnf`, `yum` redirect/alias, `dnf5`, and generic `package` declarations | Implemented partial INFO update-intent review; errata availability, installed state, execution and organizational patch frequency remain unknown |
| V-257779 | DoW consent banner must display before CLI logon | RHEL-guarded `copy`, `lineinfile`, `blockinfile`, `template`, `assemble`, `get_url`, `replace` for exact `/etc/issue` target | Implemented partial INFO phrase review; full text, file state, approval and local/remote display remain unverified |
| V-257781 | graphical display manager must not be the default target unless approved | RHEL-guarded `ansible.builtin.file` targeting `/etc/systemd/system/default.target` with literal `src`, `state`, and aliases | Implemented partial INFO symlink review; actual boot target and ISSO approval remain unknown |
| V-257792 | `vsyscall=none` | RHEL-guarded `/etc/default/grub` writer declarations and task-level Red Hat bootloader role `bootloader_settings` | Implemented partial INFO declaration review; persistent/effective GRUB state and current kernel arguments remain unknown |
| V-257793 | `page_poison=1` | Same file and role surfaces, separately mapped | Implemented partial INFO declaration review; runtime page-poisoning state remains unknown |
| V-257794 | `init_on_free=1` | Same file and role surfaces, separately mapped | Implemented partial INFO declaration review; the source check is for `/etc/default/grub`, while the fix also names `grubby` and reboot |
| V-257795 | `pti=on` | Same file and role surfaces, separately mapped | Implemented partial INFO declaration review; role-value quoting is unknown because KICS loses YAML scalar quoting |
| V-257796 | `audit=1` | Same file and role surfaces, separately mapped | Implemented partial INFO declaration review; current kernel audit arguments and auditd state remain unknown |
| V-257804 | ATM kernel module must be disabled | RHEL-guarded file-writer modules plus `community.general.kernel_blacklist` and `community.general.modprobe` | Implemented partial INFO declaration review; effective directives, exceptions and loaded-module state remain unknown |
| V-257805 | CAN kernel module must be disabled | Same file/module surfaces, separately mapped | Implemented partial INFO declaration review |
| V-257806 | FireWire kernel module must be disabled | Same file/module surfaces, separately mapped | Implemented partial INFO declaration review |
| V-257807 | SCTP kernel module must be disabled | Same file/module surfaces, separately mapped | Implemented partial INFO declaration review |
| V-257808 | TIPC kernel module must be disabled | Same file/module surfaces, separately mapped | Implemented partial INFO declaration review |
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

V-257804–V-257808 have separate source-control mappings in query
`1927b266-266e-47f5-9dd4-34be9659c1af`. The INFO review recognizes literal
`install <module> /bin/false` and `blacklist <module>` fragments from guarded
`lineinfile`, `blockinfile`, `replace`, `copy`, `template`, `assemble`, and
`get_url` tasks, plus the two versioned `community.general` modules. Exact
source-specific `/etc/modprobe.d/<module>.conf` paths permit an unknown-content
signal when the payload is external or templated; other files are selected
only when literal content mentions that module. A bare blacklist declaration
does not express the STIG's install override, and the query calls that out
without asserting a violation. It does not evaluate comments, directive
syntax, configuration precedence across files, task execution, ISSO exceptions
or loaded-module state. Dynamic target/module values and tasks without both
literal RHEL 9 guard conditions remain unselected; loops are not expanded.

V-257782 maps the `rngd` service through the same verified ansible-core 2.20.12
`service` and `systemd_service` representations. The source check asks whether
`rngd` is active, while the source fix installs `rng-tools` and enables the
service. A package declaration is only a remediation prerequisite and cannot
establish that the service is active, so it remains a documented non-equivalent
surface rather than a second control predicate. The source's FIPS-mode
exception specified for RHEL-09-671010 is not evaluated; applicability remains
unknown.

V-257781 reviews `file` and `ansible.builtin.file` declarations whose literal
destination resolves exactly to `/etc/systemd/system/default.target`, using
the documented `path`/`dest`/`name` aliases and reporting literal `src`,
`state`, and `force`. The official systemd FAQ identifies this symlink as the
default-boot-target mechanism. A declared `multi-user.target` or
`graphical.target` link is an INFO signal only: the source expressly permits a
graphical target when ISSO-approved. The query does not infer a target from
service state, resolve relative link targets, verify the live symlink, run
`systemctl get-default`, establish task execution or determine approval.
Command/shell invocations of `systemctl set-default` remain runtime-only.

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
* Ansible representation coverage is incomplete. Thirteen INFO queries map 154
  distinct controls (29 mount declarations, 13 service/file/configuration, 5 boot-argument, 30
  package declarations, 1 package-update intent, 33 sysctl, 19 SSH
  directives, 14 account-policy settings, 4 SSH file-metadata surfaces, 1
  systemd directive, 5 kernel-module controls)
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
external source content, verified `lineinfile`/`blockinfile` path aliases and
exact line attribution.

The isolated account-policy run parsed two fixtures and produced 18 exact INFO
findings for query `012a421f-0b92-4386-9729-0c58058b0d37`, with zero parse and
query-execution failures. It asserts all 14 mapped controls across
`lineinfile`, `copy.content`, and `blockinfile`, including flag settings,
literal mismatch, missing/templated values, verified path aliases,
guard/path selection and line attribution.

The isolated SSH file-metadata run parsed two fixtures and produced 28 exact
INFO findings for query `81e78b8d-ef0d-4ae7-bea5-4b9089dbc7cf`, with zero parse
and query-execution failures. It asserts the four source-control mappings,
exact configuration/key paths across file/copy/template/assemble/get_url/
lineinfile/blockinfile representations, module-specific defaults,
missing/null/template metadata, loops,
dynamic/unrelated/wildcard paths and exact line attribution.

The expanded service review parsed two fixtures and produced 25 exact INFO
findings for query `dc793bb3-8578-4c01-9d9a-94d921238cc0`, including guarded
positive and missing-property review signals for `rngd` under V-257782 and
the new auditd and autofs controls. It does not determine the source's
FIPS-mode exception or effective service state.

The isolated V-257781 symlink review parsed two fixtures and produced 7 exact
INFO findings for query `145c6768-62a7-4fd8-9d60-08661cca7dda`. It exercises
file-module FQCN/short names, path aliases, literal and unknown targets,
documented defaults, loops, unrelated resources and guard selection, with
zero parse or query-execution failures.

The isolated V-257778 package-update review parsed two fixtures and produced
8 exact INFO findings for query
`e0f3dd32-ca09-4bca-8fdc-878121521579`. It covers ansible-core 2.20.12
`dnf`/`yum` redirect, `dnf5`, and generic `package` task declarations,
including the documented `pkglist` alias, wildcard and list targets,
security/download-only values, generic backend selection, default state,
missing/null/dynamic values, loops and unselected states/managers/guards.
Unknown state is reported only when a literal `*` target makes broad update
applicability identifiable; a `latest` declaration with a dynamic target is
reported with that target unknown, while unknown state and unknown target are
not guessed. Exact result IDs, messages, search keys, resource types and
file/line/search-line attribution pass with zero parse or query-execution
failures.

The isolated V-257792–V-257796 boot-argument review parsed two fixtures and
produced 53 exact INFO findings for query
`b18cff52-4740-4993-bfd1-914d0f6dc44e`. It exercises the five controls
separately across literal GRUB file-writer declarations and guarded Red Hat
bootloader role inputs, including role `include_role`/`import_role`, `ALL` and
specific selectors, core module aliases, null/dynamic/external input, task
loops, wrong/missing guards, and the KICS scalar-quoting limitation for
`pti=on`. Exact IDs, messages, search keys, resource types, expected-result
JSON and file/line/search-line attribution pass with zero parse or
query-execution failures. The role representation is a declaration review,
not proof that the role is installed or executed, that settings persist in
`/etc/default/grub`, or that current kernel entries contain the arguments.

The isolated V-257779 run parsed two fixtures and produced 16 exact INFO
findings for query `b06c9758-8d28-415b-836e-b10e897f101d`. It tests all seven
reviewed modules, verified `lineinfile`/`blockinfile`/`replace` path aliases,
marker counts, unknown content, loop handling, path/guard selection and exact
result attribution, with zero parser or query failures.

The isolated V-257784 KICS v2.2.3 run parsed both fixtures and produced 13
exact INFO findings for query
`a66c96ae-5135-4d61-8809-9097d4503881`, with zero parse failures and zero
query-execution failures. It asserts exact IDs, messages, search keys and
task-line attribution across all eight module representations, including
verified path aliases for `lineinfile`, `blockinfile`, and `replace`.

The isolated V-257804–V-257808 KICS v2.2.3 run parsed two fixtures and
produced 12 exact INFO findings for query
`1927b266-266e-47f5-9dd4-34be9659c1af`, with zero parse failures and zero
query-execution failures. It asserts each separate control/version search key,
message and task-line attribution across file writers and both collection
modules, including aliases, module defaults, null/templated/external unknowns,
loops and unrelated or unguarded tasks.

The full custom-query-tree run passed: Terraform parsed 321 files, loaded 42
queries and reported 520 findings; Ansible parsed 193 files, loaded 40
queries and reported 713 findings. The metadata query's full-tree results
include 50 additional INFO reviews of metadata omissions on the existing SSH
directive fixtures; those exact paths, task lines, control keys and messages
are asserted separately. Both reports had zero failed files and
zero query-execution failures; exact RHEL fixture findings are asserted in
addition to scan status. The source-inventory test validates 445 separate
official control records and all implemented query mappings. Repository query
metadata was checked for duplicate query IDs and description IDs; none were
found. The new V-257792–V-257796 and V-257804–V-257808 query and description
identifiers were also checked against all 1,813 metadata files bundled in the
pinned KICS image; no collision was found. The official archive and embedded
XCCDF were previously reconciled by hash and source text as recorded above.
