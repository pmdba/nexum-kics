# Cloud Mission Owner Network SRG: first query batch

The target is Impact Level 5 application and networking IaC, not enterprise
resources. These queries are **informational review signals**, not STIG
findings or compliance determinations. The guide requires continuous monitoring
and protection; it does not prescribe per-rule Google VPC firewall logging.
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

The finding's `direction` identifies the relevant control: `INGRESS` maps to
V-259868 and `EGRESS` to V-259869. Both representations document `INGRESS` as
the default. If direction is an expression or otherwise unresolved, neither
control can be selected definitively; review both possibilities. These are
separate control requirements even when both use the same query. There is no
claim that the source requires every firewall rule to log.

Source controls:

* **V-259868 / SRG-NET-000390-CLD-000110**: continuously monitor and protect
  inbound communications against unusual or unauthorized activity.
* **V-259869 / SRG-NET-000391-CLD-000115**: continuously monitor outbound
  communications to other systems and enclaves against unusual or
  unauthorized activity.

Provider documentation:
[Terraform 8.12.0](https://github.com/hashicorp/terraform-provider-google/blob/v8.12.0/website/docs/r/compute_firewall.html.markdown),
[Ansible module source v1.16.0](https://github.com/ansible-collections/google.cloud/blob/v1.16.0/plugins/modules/gcp_compute_firewall.py),
and [Google's logging behavior](https://docs.cloud.google.com/firewall/docs/manage-vpc-firewall-rules-logging).
These versions were the latest GitHub releases observed on 2026-12-30; later
versions are not implicitly supported. No provider, collection, or cloud
resources are installed, authenticated to, or deployed by the tests.

## Predicate and limitations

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
```

The script uses the standard Linux AMD64 KICS v2.2.3 image pinned by digest in
the script and the [implementation plan](implementation-plan.md). It scans
Terraform and Ansible separately, using read-only query mounts and a temporary
report directory. It checks query ID, severity, scan/parser/query errors,
parsed-file count, exact finding count, filename, line and message. Fixtures
cover explicit bad/good, missing, null, expressions, dynamic Terraform
logging, unknown active state, ingress/egress, absent/disabled resources,
unrelated resources, and Ansible module aliases.

On 2026-12-30 the test passed: Terraform parsed 10 files and produced 7
expected review findings; Ansible parsed 13 files and produced 11 expected
review findings. This includes two separately attributed unnamed tasks in one
play. The expected positives and review-needed unknowns are counted together;
they are distinguished in each finding's message.

Do not treat a successful test run as a Cloud SRG assessment. The fixture
assertions check query behavior only. Results from other scanning tools must
remain independent and unsuppressed.

## Remaining work

V-259863, V-259864, V-259865, V-259866, V-259867, V-259870 and V-259871
have no query mapping. V-259868 and V-259869 are only partially observed by
the two GCP rules above; continuous monitoring and protection are unverified.
AWS, Oracle OCI and Azure are requested targets but have **no implemented
queries**. Add narrow checks in later batches only after verifying exact
provider/collection schemas and versions, documented defaults, actual KICS
payloads, and target-IaC relationships; do not infer enterprise resources or
network topology.
