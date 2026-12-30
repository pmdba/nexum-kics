# nexum-kics

## Copilot prompts

With this repository open, submit the shared instructions and **one** guide
prompt together. Repeat for each guide you want to implement; each guide
prompt includes inventory, implementation, testing, and integration without
requiring follow-up prompts for individual batches. Reviewable batches are
checkpoints, not reasons to pause for approval. A partial mapping or a clean
scan is not a compliance assessment.

### Shared instructions

```text
Work in this repository on the guide specified in the accompanying prompt.
Inventory and implement all source-backed, statically observable portions as
custom KICS Rego queries for Terraform and Ansible, wherever a supported
representation can be verified.

Use https://www.cyber.mil/stigs/downloads as the primary source for official
STIG/SRG archives. Record exact archive URLs, guide versions/releases, dates,
and individual control identifiers, rule versions, titles and requirements.
Verify citations against the actual source. If an official archive cannot
be obtained, use an accessible authoritative or clearly identified public
mirror only after pinning its revision and recording its provenance; label
the inventory and mappings provisional until reconciled with the official
archive. Do not invent source URLs, controls, requirements or coverage. If a
guide cannot be enumerated, explicitly mark its inventory incomplete.

First inspect the repository, existing inventory, queries, tests, CI and
instructions. Reuse verified work without duplicating it or discarding
uncommitted changes. Discover the existing pinned standard checkmarx/kics
image; if none is pinned, use the standard Linux AMD64 KICS v2.2.3 image
checkmarx/kics@sha256:8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816.
Inspect documentation, examples, bundled libraries, actual parsed input,
metadata and result schema, query discovery, and CLI behavior for that exact
image before designing artifacts. Do not build a custom image or assume
Terraform and Ansible inputs have the same shape. Verify the image identity
and executable version before relying on tests.

Create or update a source-backed inventory and implementation plan for the
specified guide in the repository before implementation. Enumerate every
control in the guide, keeping distinct controls and requirements separate
even where a query overlaps. Record each full requirement, source location, classification
(statically checkable, partially checkable, manual/runtime, or out of scope),
and rationale. For each potential static portion identify applicable IaC
representations, exact provider resource or Ansible module and property,
verified stable provider/collection version and source, expected behavior,
documented defaults, missing/null and unknown/expression handling, proposed
predicate and fixtures, and what remains unobservable. Mark candidates
unverified until their source, schema and parser behavior have been checked.
Prioritize unmapped controls and high-impact verified observations, but also
identify additional provider, module and representation gaps for controls
that already have a partial mapping.

Systematically discover applicable representations for each control rather
than assuming a single product or using only examples from prior batches.
Verify current stable provider and collection versions against their
authoritative versioned schemas and record retrieval dates. Do not infer
provider behavior, resource defaults, OS/engine identity, deployment scope,
network topology, traffic roles, approval status, or applicability from names
or unrelated resources. Distinguish declared configuration from effective
state, human/organizational evidence, operational behavior and control
approval. Do not deploy or execute the infrastructure under review.

After inventorying, implement every verified, defensible static portion in
reviewable batches, continuing automatically through all controls and
candidate representations for this guide. Check for existing equivalent
queries and reuse them only when their semantics actually match; preserve a separate mapping
for every source control. Use stable, unique query and description IDs, and
check collisions against repository and bundled KICS metadata. A review
signal may identify a declared setting or relationship without asserting a
violation; label it accordingly. Never claim that a finding or its absence
establishes compliance. Report unknown values as unknown where the applicable
resource is identifiable; do not silently treat them as compliant or flag
unrelated resources. If unknown applicability prevents safe selection,
document that coverage gap instead of guessing. Do not invent an approved
CRL/OCSP allowlist: approval requires an authoritative, maintained source.
Effective paths, approval, and runtime protection require external evidence.

For every query add KICS-compatible metadata and fixtures, including at least
one positive and one relevant negative or unselected case, expected KICS
results, and applicable explicit, missing, null, unknown/expression, dynamic,
multiple-resource and unrelated-resource cases. A negative fixture for an
informational review is not necessarily a compliant control example.
Exercise Terraform and Ansible separately when genuinely supported, including
actual parser shapes, aliases, defaults, unsupported syntax and task-location
limitations. Verify exact query IDs, findings, messages, file/line
attribution and search keys, and assert zero parse and query-execution
failures in both isolated and full custom-query-tree scans. Do not rely only
on the scanner process exit code: verify the pinned image's report and exit
semantics, including cases where findings are ignored on exit.

Integrate reproducible container and CI execution without a custom image.
Verify actual CLI arguments, mounts, libraries, permissions, report paths,
and how custom and built-in queries are loaded; do not assume custom -q
retains bundled queries. Publish reports and make execution, parse, query,
or report-production failures fail the job, while findings do not fail this
evaluation gate. If Checkov, KICS, ansible-lint or other scanners are present,
run and report each independently; do not merge, suppress or waive results.
Avoid new dependencies unless necessary.

Update the inventory, control-to-query mapping, versions, predicates, unknown
handling, limitations, commands, test outcomes and remaining blockers as
work progresses. Keep a compact coverage matrix by guide, control, provider/
module and IaC representation showing implemented, unsupported, manual,
unverified and blocked portions. Continue investigating and implementing
until all enumerated controls and identified representations have been
assessed and every verified defensible candidate is implemented and tested,
or a concrete source, schema, tooling or evidence blocker prevents progress.
Do not equate one query per control with complete coverage or claim that all
possible rules have been found merely because the current list is exhausted.
If a blocker appears, pursue independent unblocked work before reporting it.
Ask for input only when a consequential scope or behavior decision cannot be
resolved from source and repository context. Do not commit or push unless
explicitly requested.

Finish with a concise summary for this guide of implemented and partial
coverage, remaining candidates and blockers, source verification status, and tests
passed, failed or unavailable. State clearly what remains manual or runtime
and whether enumeration or representation coverage is incomplete. If execution
must stop before completion, record exactly what remains in the repository so
a later session can resume without repeating completed investigation.
```

### Cloud Computing Mission Owner Network SRG

```text
Apply the shared instructions to the Cloud Computing Mission Owner Network
Security Requirements Guide. Examine AWS, OCI, Azure and Google Cloud
Terraform resources and Ansible modules wherever supported. Verify exact
provider/collection schemas and defaults; do not infer provider behavior,
enterprise resources, network topology, traffic roles or CAP/VDSS traversal.
Separate CRL/OCSP source declarations from approval and runtime validation.
Prioritize unmapped controls, then assess further representations of mapped
controls. Continue through all verified candidates in this guide in
reviewable batches without waiting for another prompt.
```

### Network Infrastructure Policy STIG

```text
Apply the shared instructions to the Network Infrastructure Policy STIG.
Separate policy and administrative requirements requiring human evidence
from settings actually represented in supported Terraform resources or
Ansible modules. Do not equate an individual configuration setting with
approval or implementation of an organizational policy. Continue through
all verified candidates in this guide in reviewable batches without waiting
for another prompt.
```

### Network Device Management SRG

```text
Apply the shared instructions to the Network Device Management Security
Requirements Guide. Identify specific supported network-device modules and
their documented options and versions before writing checks; do not assume
generic Ansible tasks configure a particular device. Distinguish declared
configuration from operational verification and account for unparsed
commands or templates. Continue through all verified candidates in this
guide in reviewable batches without waiting for another prompt.
```

### Red Hat Enterprise Linux 9 STIG

```text
Apply the shared instructions to the Red Hat Enterprise Linux 9 STIG.
Establish when a supported Terraform resource or Ansible configuration
actually targets RHEL 9; avoid applying OS-specific checks to arbitrary
hosts or assuming host identity from a name. Distinguish declarative
configuration from commands, templated content and runtime state that KICS
cannot reliably evaluate. Continue through all verified candidates in this
guide in reviewable batches without waiting for another prompt.
```

### Kubernetes STIG

```text
Apply the shared instructions to the Kubernetes STIG as represented in
supported Terraform resources and Ansible modules. Verify specific resource
shapes, versions and KICS parser behavior; do not assume embedded or
templated manifests are parsed like standalone Kubernetes manifests.
Include workload or cluster scope only when both the cited control and
resource support it. Continue through all verified candidates in this guide
in reviewable batches without waiting for another prompt.
```

### Database SRG

```text
Apply the shared instructions to the Database Security Requirements Guide.
Identify applicable database engines, provider resources, Ansible modules,
properties and versions explicitly; do not generalize an engine-specific
setting to every database. Separate service configuration observable in IaC
from database-internal settings, operational behavior and evidence requiring
database access. Continue through all verified candidates in this guide in
reviewable batches without waiting for another prompt.
```
