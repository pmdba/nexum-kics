# nexum-kics

## Copilot prompt sequence

These prompts guide Copilot through designing and building custom KICS queries;
they are not themselves a completed rule set or a compliance assessment. Run
them in order in a Copilot session with this repository open. Include the
shared instructions with every prompt, especially when starting a new session.
Review the control inventory before implementing queries, and review each
domain's results before continuing. If sources or tooling are unavailable,
record the limitation rather than inventing control text or test results.

### Shared instructions

```text
Work in this repository. Build custom KICS Rego queries for Terraform and
Ansible that run with a pinned version of the standard checkmarx/kics container
image, without a custom image. Inspect the repository and the documentation and
examples for that exact KICS version before choosing a layout or commands.
Use KICS's actual parsed input and query result schema, metadata requirements,
and bundled libraries; do not assume Terraform and Ansible have the same input
shape. Use unique, stable query IDs. Keep the query scope, provider/module
versions, assumptions, and limitations explicit.

Use the six source guides linked in the inventory prompt. Verify control IDs,
titles, versions, requirements, and URLs against the source before citing them.
Distinguish a control's full requirement from the portion observable in IaC:
do not claim compliance based only on a static finding or absence of findings.
Mark manual, runtime, organizational, unsupported, or ambiguous checks as such.
Do not invent controls, resource properties, defaults, or evidence. If access
to a source is blocked, say so and leave the affected work unverified.

For each implementable check, create KICS-compatible query metadata and fixtures:
at least one violating positive and one compliant negative, plus KICS expected
results as appropriate. Cover relevant missing, explicit, unknown/expression,
and unrelated-resource cases; verify finding counts and file/line attribution.
Test Terraform and Ansible separately where each is genuinely supported. Do not
silently treat an unknown value as compliant or flag unrelated resources.
Document unsupported syntax and cases that require runtime evidence. Keep
changes focused, avoid new dependencies unless necessary, and run targeted
tests before reporting what passed, failed, or could not be run.
```

### 1. Inventory and design

```text
Using the shared instructions, inspect this repository and produce a
source-backed control inventory and implementation plan for:

- Cloud Computing Mission Owner Network Security Requirements Guide:
  https://www.stigviewer.com/stigs/cloud_computing_mission_owner_network_security_requirements_guide
- Network Infrastructure Policy STIG:
  https://www.stigviewer.com/stigs/network_infrastructure_policy
- Network Device Management SRG:
  https://www.stigviewer.com/stigs/network_device_management_security_requirements_guide
- Red Hat Enterprise Linux 9 STIG:
  https://www.stigviewer.com/stigs/red_hat_enterprise_linux_9
- Kubernetes STIG: https://www.stigviewer.com/stigs/kubernetes
- Database SRG: https://www.stigviewer.com/stigs/database_security_requirements_guide

For each guide, inventory its controls, recording the guide version/release,
control identifier, title, source URL, and a concise requirement. Classify each
as statically checkable, partially checkable, manual/runtime, or out of scope,
with a rationale. For checkable portions identify the exact Terraform resource
or Ansible module and property, supported provider/module version, expected
behavior, missing and unknown-value behavior, and proposed query and fixtures.
Mark unverified entries and avoid implying complete coverage if the source
cannot be enumerated. Show overlaps and trace every proposed query to its
source controls without collapsing distinct requirements.

Propose a prioritized, incremental implementation order, a directory and
metadata convention compatible with the pinned KICS image, and a test and
container execution strategy. Record the inventory and plan in the repository.
Do not implement the queries yet. Summarize open questions for review.
```

### 2. Cloud mission owner network controls

```text
Using the shared instructions and reviewed inventory, implement the
statically checkable portions of the Cloud Computing Mission Owner Network
Security Requirements Guide. Start with the highest-priority verified controls
and proceed in reviewable batches. Cover Terraform and Ansible only where the
inventory establishes an applicable representation; do not infer provider
behavior or network topology. Add the query artifacts and targeted fixtures,
run them with the pinned KICS image, and update the control-to-query mapping,
coverage limitations, and test results. List remaining controls and blockers.
```

### 3. Network infrastructure policy controls

```text
Using the shared instructions and reviewed inventory, implement the
statically checkable portions of the Network Infrastructure Policy STIG.
Separate policy or administrative requirements requiring human evidence from
settings actually represented in supported Terraform or Ansible resources.
Work in reviewable batches; add query artifacts and targeted fixtures, run
them with the pinned KICS image, and update the mapping, limitations, results,
and remaining controls. Reuse an existing check only when its scope and
semantics really match, preserving traceability to every applicable control.
```

### 4. Network device management controls

```text
Using the shared instructions and reviewed inventory, implement the
statically checkable portions of the Network Device Management SRG. Identify
specific supported device modules and their documented options before writing
checks; do not assume generic Ansible tasks configure a particular device.
Distinguish configuration evidence from operational verification. Work in
reviewable batches; add query artifacts and targeted fixtures, run them with
the pinned KICS image, and update the mapping, limitations, results, and
remaining controls.
```

### 5. RHEL 9 controls

```text
Using the shared instructions and reviewed inventory, implement the
statically checkable portions of the RHEL 9 STIG. Establish when a supported
Terraform or Ansible resource actually targets RHEL 9; avoid applying
OS-specific checks to arbitrary hosts. Distinguish declarative configuration
from commands, templated content, and runtime state that KICS cannot reliably
evaluate. Work in reviewable batches; add query artifacts and targeted
fixtures, run them with the pinned KICS image, and update the mapping,
limitations, results, and remaining controls.
```

### 6. Kubernetes controls

```text
Using the shared instructions and reviewed inventory, implement the
statically checkable portions of the Kubernetes STIG as represented in
supported Terraform resources and Ansible modules. Identify the specific
resource shapes and versions; do not assume that KICS parses embedded or
templated manifests like standalone Kubernetes manifests. Include cases for
workload or cluster scope only when the cited control and resource support it.
Work in reviewable batches; add query artifacts and targeted fixtures, run them
with the pinned KICS image, and update the mapping, limitations, results, and
remaining controls.
```

### 7. Database controls

```text
Using the shared instructions and reviewed inventory, implement the
statically checkable portions of the Database SRG. Identify the supported
database engines, provider resources, and Ansible modules explicitly; do not
generalize an engine-specific setting to every database. Separate service
configuration that IaC can observe from database-internal and operational
checks. Work in reviewable batches; add query artifacts and targeted fixtures,
run them with the pinned KICS image, and update the mapping, limitations,
results, and remaining controls.
```

### 8. Container integration and final validation

```text
Using the shared instructions, integrate and validate the implemented queries
in a CI/CD workflow using the pinned standard KICS container image. Verify the
image's actual CLI options, query and library paths, mount permissions, and
query discovery against that version. Document reproducible commands for
scanning Terraform and Ansible, including how custom queries and any desired
built-in queries are loaded: do not assume -q automatically retains the
defaults. Make reports available as pipeline artifacts.

Run the positive and negative fixtures and an end-to-end container scan for
each supported platform. Assert query IDs, finding counts and locations, and
that negative and unrelated cases do not produce findings. Confirm that
invalid queries or scanner failures fail the job, while findings are reported
without failing the evaluation gate; verify the image's exit-code behavior
rather than masking all nonzero exits. If other scanners are present, run and
report each independently without merging, suppressing, or waiving results.

Update the usage documentation with the image version, exact commands, report
locations, supported scope, mapping, limitations, and steps for adding and
testing a query. Summarize verified coverage, unimplemented/manual controls,
test outcomes, and any blocked verification; do not claim full compliance.
```
