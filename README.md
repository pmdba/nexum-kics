# nexum-kics

## Copilot prompt

Use the following prompt in a Copilot session with this repository open. It
combines inventory, implementation, testing, and integration into one
continuous task: reviewable batches are checkpoints, not reasons to wait for
another prompt. A partial mapping or a clean scan is not a compliance
assessment.

```text
Work in this repository. Inventory and implement all source-backed,
statically observable portions of the following guides as custom KICS Rego
queries for Terraform and Ansible, wherever a supported representation can
be verified:

- Cloud Computing Mission Owner Network Security Requirements Guide
- Network Infrastructure Policy STIG
- Network Device Management Security Requirements Guide
- Red Hat Enterprise Linux 9 STIG
- Kubernetes STIG
- Database Security Requirements Guide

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

Create or update a source-backed inventory and implementation plan in the
repository before implementation. Enumerate every control in each obtainable
guide, keeping distinct controls and requirements separate even where a query
overlaps. Record each full requirement, source location, classification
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
For cloud controls examine AWS, OCI, Azure and Google Cloud and both Terraform
and Ansible where supported. For other guides determine applicable device
modules, RHEL 9 targeting evidence, Kubernetes resource shapes, and database
engines and service/module versions from the actual source and schemas.
Verify current stable provider and collection versions against their
authoritative versioned schemas and record retrieval dates. Do not infer
provider behavior, resource defaults, OS/engine identity, deployment scope,
network topology, traffic roles, approval status, or applicability from names
or unrelated resources. Distinguish declared configuration from effective
state, human/organizational evidence, operational behavior and control
approval. Do not deploy or execute the infrastructure under review.

After inventorying, implement every verified, defensible static portion in
reviewable batches, continuing automatically through the remaining guides and
candidate representations. Check for existing equivalent queries and reuse
them only when their semantics actually match; preserve a separate mapping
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

Finish with a concise per-guide summary of implemented and partial coverage,
remaining candidates and blockers, source verification status, and tests
passed, failed or unavailable. State clearly what remains manual or runtime
and whether enumeration or representation coverage is incomplete.
```
