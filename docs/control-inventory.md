# Control inventory

Assessment date: 2026-12-30.

The machine-readable inventory is [`control-inventory.csv`](control-inventory.csv).
It contains 854 enumerated controls from all six XCCDF documents: 649 classified
as partially checkable and 205 as manual/runtime. The CSV does not contain
statically checkable entries: no Terraform resource/provider or Ansible
module/property was verified from the source text for a complete static
finding.

**Source status:** Official archives were retrieved and reconciled for Network
Infrastructure Policy, Network Device Management, RHEL 9, Kubernetes and
Database. Cloud remains provisional against the pinned mirror. Source
verification does not establish complete implementation coverage for any guide.
Classifications do not establish that manual/runtime controls have no
statically observable portion; representation assessment is incomplete.

For the Network Device Management Security Requirements Guide V5R5, the
official archive URL was retrieved on 2026-12-30.
Archive SHA-256 is
`d6f4415ed5cb4d4c5e589b3e8060203f43742b490aa30be479c774c6ef292a92`;
the embedded XCCDF SHA-256 is
`b63793befe19ba4ede75f8ed2155c97942b96571339cb6faa2599c646995b3cb`.
All 99 rule IDs, rule versions, severities and titles match the inventory.
The XCCDF benchmark version is 5, with accepted status date 2026-05-23; the
archive release label is Release 5, Benchmark Date 01 Jul 2026. See the
[NDM coverage assessment](network-device-management-coverage.md).

Current NDM mapping status: V-202017 and V-202020 have INFO declaration-review
queries; V-202112, V-264307, V-264308, V-202127 and V-213467 now have
versioned Terraform/Ansible declaration-review queries. V-202111 now has
versioned Terraform/Ansible SNMP user-authentication declaration-review
queries. V-202132 now has an IOS XE login method-list review and NX-OS AAA
server-host review. V-202013 through V-202016 have source/schema assessments
but no verified account-lifecycle event selector. V-202054 and V-202055 have separate source/schema assessments but no verified
structured shared-account authentication sequence or replay-resistant
mechanism property, respectively. V-202021 remains
manual/runtime. V-202019 now has an IOS XE attempt-count review query;
15-minute lockout duration and Ansible representations remain uncovered.
The other 82 controls and additional vendor/module
representations remain unassessed. The mapped signals do not
establish compliance or effective device state.

For the Network Infrastructure Policy STIG specifically, the enumerated copy
is pinned to `CyberSecDef/Cyber.Trackr.Live` commit
`2cc594781a66d762afd599fc031adc770feadad0` (XCCDF blob
`0a539dcdf3da306f59ea1b68c070d59a9417af5f`), retrieved 2026-12-30. Its
67 rule IDs, versions, severities, titles, checks and fixes were matched
against the [official V10R7 archive](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Network_Infrastructure_Policy_V10R7_STIG.zip)
retrieved 2026-12-30. Its XCCDF is byte-identical to the pinned mirror.
See the [Network Infrastructure Policy coverage assessment](network-infrastructure-policy-coverage.md)
and [per-control mapping register](network-policy-mapping.csv).

The repository does not include the downloaded XML or zip. The source manifest
records official archive URLs, embedded XCCDF filenames and hashes where
reconciled, and pinned mirror provenance where mirrors were needed:
[`source-manifest.json`](source-manifest.json).

## Guide summary

| Guide | Version/release | Enumerated controls | Official source target | XCCDF used for enumeration |
|---|---|---:|---|---|
| Cloud Computing Mission Owner Network Security Requirements Guide | V1R2, Benchmark date 2025-01-30 | 9 | [Official archive target](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Cloud_Computing_Mission_Owner_NET_SRG_V1R2.zip) | [Pinned XCCDF mirror](https://github.com/CyberSecDef/Cyber.Trackr.Live/blob/48113e8742138b4e6f0ac6d0c2e4919a535a97ad/cyber.trackr.live/resources/data/stig/U_Cloud_Computing_Mission_Owner_NET_SRG_V1R2_Manual-xccdf.xml), provisional |
| Network Infrastructure Policy STIG | V10R7, Benchmark date 2024-10-24 | 67 | [Verified official archive](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Network_Infrastructure_Policy_V10R7_STIG.zip) | [Pinned XCCDF mirror](https://github.com/CyberSecDef/Cyber.Trackr.Live/blob/2cc594781a66d762afd599fc031adc770feadad0/cyber.trackr.live/resources/data/stig/U_Network_Infrastructure_Policy_STIG_V10R7_Manual-xccdf.xml), byte-identical to official |
| Network Device Management Security Requirements Guide | V5R5, Benchmark date 2026-07-01 | 99 | [Verified official archive](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_NDM_V5R5_SRG.zip) | XCCDF embedded in the official archive; SHA-256 recorded in [`source-manifest.json`](source-manifest.json) |
| Red Hat Enterprise Linux 9 STIG | V2R10, Benchmark date 2026-09-30 | 445 | [Verified official archive](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_RHEL_9_V2R10_STIG.zip) | Embedded XCCDF; hashes in [`source-manifest.json`](source-manifest.json) |
| Kubernetes STIG | V2R6, Release 6, Benchmark date 2026-04-01 | 92 | [Verified official archive](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Kubernetes_V2R6_STIG.zip) | Embedded XCCDF; archive and XCCDF SHA-256 recorded in [`source-manifest.json`](source-manifest.json) |
| Database Security Requirements Guide | V4R6, Benchmark date 2026-09-30 | 142 | [Verified official archive](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Database_V4R6_SRG.zip) | Embedded XCCDF; hashes in [`source-manifest.json`](source-manifest.json) |

The release date in the CSV is the XCCDF status date or benchmark plain-text
release field. Official archive reconciliation is recorded per guide in the
source manifest and guide coverage documents.

## Continuation status

At this checkpoint, 204 distinct controls have partial INFO mappings, none has
full static coverage, and 650 have no query mapping. The 650 comprise 445
currently classified partially checkable and 205 classified manual/runtime;
the latter classification does not exclude undiscovered static portions.
Counts by guide are Cloud 9 mapped / 0 unmapped, Network Infrastructure
Policy 5 / 62, Network Device Management 10 / 89, RHEL 9 154 / 291,
Kubernetes 11 / 81, and Database 15 / 127. All mapped controls have
additional unobservable or unassessed portions.

The guarded mount candidate documented in
[`rhel-9-stig-coverage.md`](rhel-9-stig-coverage.md) now has 29 partial INFO
mappings; its remaining representations are not exhausted. Continue through
the unmapped controls in each guide's mapping register, including those
currently classified manual/runtime. For RHEL and Kubernetes select rows
with empty Terraform and Ansible query IDs; for Database select empty
`query_ids`; for Network Infrastructure Policy use both mapping-status
columns. Network Device Management has seven assessed-but-unmapped controls
and 81 controls without a control-specific provider/module assessment, plus
one manual/runtime control. V-202051's account-declaration candidate and
specific parser/fixture next steps are recorded in
[`network-device-management-coverage.md`](network-device-management-coverage.md).
The Cloud guide still needs official archive
reconciliation; its recorded archive URL returned HTTP 404 on 2026-12-31.
Do not treat these queues as proof that all representations have been found.

Latest validation: `python tests\test_rhel9_mount_declaration_review.py`
passed 57 exact isolated findings and checked query/description IDs against
repository and bundled metadata; `python tests\test_rhel9_inventory.py`
and `python tests\test_kubernetes_stig_inventory.py` passed. The full
`python tests\test_custom_query_tree.py` run reported Terraform 366 files /
59 queries / 798 findings and Ansible 246 files / 60 queries / 1117 findings,
with zero parse or query-execution failures. Pylance syntax-check requests
timed out; the modified Python tests themselves executed successfully.
`python tests\test_network_policy_inventory.py` also verifies that all
aggregate inventory records have the correct CSV field count, and
`python tests\test_ndm_user_authorization.py` passed its existing isolated
Terraform and Ansible fixtures.
Re-run these commands after the next batch; findings are informational.

The Kubernetes V2R6 archive was retrieved and reconciled on 2026-12-31.
All 92 controls, versions, severities and titles are transcribed from the
official embedded XCCDF; the dedicated
[Kubernetes source inventory](kubernetes-stig-inventory.csv) includes full
descriptions, check/fix text and XCCDF rule locations. See the
[Kubernetes coverage assessment](kubernetes-stig-coverage.md) and
[Terraform/Ansible representation matrix](kubernetes-stig-mapping.csv).

## CSV fields

Each row records the guide, full version/release label, control identifier,
rule identifier, rule version, severity, title, concise requirement,
classification, rationale, verified archive URL where available, XCCDF filename and mirror,
and source verification status. The concise requirement is the XCCDF rule
title. The classification is intentionally conservative:

* **Statically checkable**: not assigned in this inventory.
* **Partially checkable**: source text contains an implementation or
  configuration observable, but the complete requirement still depends on
  missing applicability, runtime state, scope, or approval evidence. Some
  exact IaC representations are verified and mapped for NIP V-251358 and
  V-251368; remaining controls and candidate representations are not assumed
  verified.
* **Manual/runtime**: policy, organizational, topology, vendor, deployed-state
  or operational evidence is required.
* **Out of scope**: not assigned because no repository scope for physical
  network devices or deployed systems was verified.

An IaC finding or a clean scan is not a compliance determination. The CSV
preserves the full control title but does not claim that title is fully
observable in static code.

The NIP mapping register now records verified, informational Terraform and
Ansible observations for V-251358 (declared Internet/Internet-gateway default
routes) and V-251368 (declared cloud security-rule allow entries) across AWS,
Azure, Google Cloud, and OCI. These do not assert enclave applicability,
perimeter bypass, deny-by-default status, or compliance. See the dedicated
[coverage assessment](network-infrastructure-policy-coverage.md) for query
IDs, provider/collection versions, exact properties, limitations, and the
unmapped control and representation gaps.

## Verified example entries

These entries are present in the enumerated XCCDF mirrors and are not
invented. Their exact source-text details should be rechecked against the
official zip before implementation.

| Identifier | Title | Source | Classification |
|---|---|---|---|
| V-259863 | The Infrastructure as a Service (IaaS)/Platform as a Service (PaaS) must implement a security stack that restricts traffic flow inbound and outbound between the IaaS and the Boundary Cloud Access Point (BCAP) or Internal Cloud Access Point (ICAP) connection. | [Official target](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Cloud_Computing_Mission_Owner_NET_SRG_V1R2.zip) | Partially checkable |
| V-251338 | An Intrusion Detection and Prevention System (IDPS) must be deployed to monitor all unencrypted traffic entering and leaving the enclave. | [Pinned XCCDF mirror](https://github.com/CyberSecDef/Cyber.Trackr.Live/blob/2cc594781a66d762afd599fc031adc770feadad0/cyber.trackr.live/resources/data/stig/U_Network_Infrastructure_Policy_STIG_V10R7_Manual-xccdf.xml) | Partially checkable |
| V-202074 | The network device must terminate all network connections associated with a device management session at the end of the session, or the session must be terminated after five minutes of inactivity except to fulfill documented and validated mission requirements. | [Official target](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_NDM_V5R5_SRG.zip) | Partially checkable; a vendor-specific timeout declaration may be observable, while mission exceptions and effective session termination remain manual/runtime. |
| V-258039 | RHEL 9 Bluetooth must be disabled. | [Official target](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_RHEL_9_V2R10_STIG.zip) | Partially checkable |
| V-242421 | Kubernetes Controller Manager must have the SSL Certificate Authority set. | [Official target](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Kubernetes_V2R6_STIG.zip) | Manual/runtime in the current mapping; static representations remain to be assessed. |
| V-242447 | The Kubernetes Kube Proxy kubeconfig must have file permissions set to 644 or more restrictive. | [Official target](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Kubernetes_V2R6_STIG.zip) | Partially checkable |
| V-206521 | The DBMS must enforce approved authorizations for logical access to information and system resources in accordance with applicable access control policies. | [Official target](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Database_V4R6_SRG.zip) | Manual/runtime |

## Overlap and trace rules

No control identifiers are merged. Cloud network traffic, network-policy IDPS
deployment, network-device session termination and database authorization are
distinct requirements even if a topology or identity resource is shared. One
source control may be associated with one or many implementation checks; a
query must retain a separate source-control trace. A shared infrastructure
resource does not collapse different requirements or findings.

## Cloud guide implementation gate

The Cloud guide's nine controls are inventoried below in candidate priority
order by XCCDF severity (High before Medium). Informational GCP firewall
and AWS firewall logging and OCI flow logging queries address observable
portions of V-259868 and V-259869; Azure IDPS mode and exception and AWS
stateless action queries and Google Cloud IDS alert-scope review address
portions of V-259867. AWS server-certificate
revocation and ALB client-certificate expiry reviews are possible partial
observations for V-259870. They do not determine
compliance or prove that a resource is in scope.
The AWS Inspector scan-type review is a possible partial observation for
V-259865 and does not establish scanner qualification or operating scans.
The AWS ALB client-authentication review is a possible partial observation
for V-259871; approved revocation checking remains unverified.
The AWS internet-gateway default-route review is extended by Azure, Google
and OCI default-route reviews as partial observations for V-259864; application
scope and CAP/VDSS traversal remain unverified.
The AWS all-protocol ingress review is a possible partial observation for
V-259866; traffic roles and effective separation remain unverified.
The AWS boundary protocol review is a possible partial observation for
V-259863; BCAP/ICAP applicability and the effective stack remain unverified.
Azure and OCI NSG and Google firewall protocol reviews provide additional partial observations for
V-259863 and, for ingress or unknown direction, V-259866. Azure flow-log
enabled-state review maps separately to V-259868 and V-259869, with target
and direction unresolved.
An AWS ALB trust-store revocation-source review adds a separate partial
observation for V-259871; CRL contents, approval and association remain unknown.
See [Cloud query coverage](cloud-query-coverage.md) for exact versions,
predicates, missing and unknown handling, fixtures and limitations.

The source checks themselves require architecture review, applicability
decisions (including SaaS and Impact Level cases), approval, effective
placement, continuous operation, or external evidence. A resource declaration
or absent IaC match cannot prove those conditions. The high/medium priority
labels below are the severity of the XCCDF rule in the mirror, not KICS
severity or implementation feasibility.

| Priority | Control | Requirement (full XCCDF title) | Provisional classification | Static-query mapping | Blocker |
|---|---|---|---|---|---|
| High | V-259863 / SRG-NET-000205-CLD-000085 | IaaS/PaaS must restrict inbound and outbound traffic between IaaS/PaaS and the BCAP/ICAP connection. | Partially checkable | AWS Terraform `f8105c4b-8010-4698-bb52-4d2e6501e0d1` and Ansible `a129d7c6-4902-4a45-aa7e-fb5e69f453e5`; Azure Terraform `48d1c32f-637d-4b40-9f5b-b35e522f09d0` and Ansible `fde9a2c6-5054-4719-8117-755827a2872d`; OCI Terraform `30f751a7-645e-49d5-9318-9d83df274e54` and Ansible `be9eeb61-75d8-421a-b857-09214ecac40a`; Google Terraform `12a09bf5-dc8e-4e16-ae7e-6b81d7317009` and Ansible `138a05c9-c6e1-4f4d-98be-77b47e68d9c1`, all-protocol review; informational only. | Boundary attachment, dedicated infrastructure applicability, source/destination restrictions, and effective security stack remain unverified. |
| High | V-259864 / SRG-NET-000205-CLD-000090 | Internet-facing mission applications must traverse CAP and VDSS before communicating with the internet. | Partially checkable | AWS Terraform `e806f054-0f68-4ad8-83e8-a3b4f20f04d9` and Ansible `45552ebc-60e8-485e-802d-554b673bb959`; Azure Terraform `fbfd5bb0-77b7-42c1-961e-939288eeffdd` and Ansible `a9ef1552-7f11-4cfb-8290-75a7e00507da`; Google Terraform `692acdc7-1c35-4ba6-8371-9bd5f7c93990` and Ansible `fc2b0d1e-4dcf-48ae-8609-3c83c0834668`; OCI Terraform `495c33a7-6a13-4330-b55d-2b4576cc4a5b` and Ansible `76935d89-b20b-4109-a44f-bf5eef183d60`, default-route review; informational only. | App exposure, effective routing, route-table/subnet associations and CAP/VDSS traversal remain unknown; exemptions depend on SaaS and CSP control. |
| High | V-259867 / SRG-NET-000383-CLD-000105 | IaaS/PaaS mission owner must configure IDPS protecting DoD VMs, services, and applications. | Partially checkable | Azure Terraform `2b81fcb8-c59a-4ebd-a350-82e5fb5c5aa4` (mode), `36b6352a-615f-4229-8815-40a2192ea633` (exceptions); AWS `c641571b-9cb2-4686-b3d2-9d72d0e86b66` (Terraform), `50c94d67-8991-45ed-94ce-edb45bb77a3b` (Ansible) stateless defaults, and `1c155001-eb9b-4633-81bc-6bd410b4cad2` (Terraform) matching rules; Google Terraform `22f0cd27-9a11-430b-b599-efc5d8020825` (IDS alert scope). Informational review only. | Source calls for SLA/architecture evidence, effective monitor placement, scope, prevention, and an encrypted connection to CSSP. Parent policy, match criteria, effective impact and approval of exceptions are not evaluated; coverage is limited to listed representations. |
| High | V-259870 / SRG-NET-000580-CLD-000070 | IaaS/PaaS must use certificate path validation so revoked user/machine credentials cannot establish sessions. | Partially checkable | AWS Terraform `8fe260ad-12dc-4e72-b9b7-ebbc41c9f169`, outbound server-certificate action review; `9331dcdb-1610-4470-8d9d-4acf2b388871`, ALB client-certificate expiry review. Applicability unverified. | Expiry is path-validation context, not a revocation test. Applicability to user/machine sessions, effective path validation and session behavior remain unverified. |
| High | V-259871 / SRG-NET-000580-CLD-000075 | IaaS/PaaS must use DoD-approved OCSP responder or CRL for PKI authentication. | Partially checkable | AWS Terraform `aa6a24f8-4f52-4695-a55d-c494bdd8b68a`, ALB client-authentication review, and `b9e8603e-01ba-455c-9e83-28b1e638210e`, trust-store revocation-source review; informational only. | Revocation file contents and approval, user scope, association and PKI/session integration are not established. Source also specifies CAC/PKI and Impact Level-specific details. |
| Medium | V-259865 / SRG-NET-000205-CLD-000095 | IaaS/PaaS must configure ACAS or qualifying scanning and communicate flaw remediation data to CSSP. | Partially checkable | AWS Terraform `65ada6a2-a6d1-4c7d-bc80-e215d1bda5af`, Inspector EC2 scan-scope review; informational only. | Workload applicability, scanner qualification, operating scans, reporting and CSSP communication are unverified. Other scanners may apply. |
| Medium | V-259866 / SRG-NET-000205-CLD-000100 | IaaS/PaaS must maintain separation of management and data traffic. | Partially checkable | AWS Terraform `d7817d9d-4fa4-4b28-bcc5-b32f915c7a34` and Ansible `cdc7aae5-7b9f-4db6-9f8f-787ca04c5b33`; Azure Terraform `48d1c32f-637d-4b40-9f5b-b35e522f09d0` and Ansible `fde9a2c6-5054-4719-8117-755827a2872d`; OCI Terraform `30f751a7-645e-49d5-9318-9d83df274e54` and Ansible `be9eeb61-75d8-421a-b857-09214ecac40a`; Google Terraform `12a09bf5-dc8e-4e16-ae7e-6b81d7317009` and Ansible `138a05c9-c6e1-4f4d-98be-77b47e68d9c1`, inbound or unknown direction; informational only. | Logical separation requires identifying the management/data planes and effective architecture. No traffic roles are inferred. SaaS is excluded by source check. |
| Medium | V-259868 / SRG-NET-000390-CLD-000110 | IaaS/PaaS must continuously monitor and protect inbound communications for unusual or unauthorized activity. | Partially checkable | GCP `42ba38a3-0a52-4ede-9f86-f3e3e760e949` (Terraform), `6ca4dba2-7c6b-46c5-b49d-d20e3460e4bf` (Ansible), for ingress; AWS `084f38a8-9257-40b6-9618-1565a44f60b4` (Terraform), OCI `b06ce406-b386-4330-9f6a-c4377c468ce7` (Terraform), `cbf8d8b6-11e6-433e-af46-14044e5c22c3` (Ansible), Azure `fd738131-1af9-41b6-9a18-419cce20244c` (Terraform), direction unresolved; informational review. | Source requires appropriate inbound ACL/filter detection and continuous monitoring; event behavior, coverage, and cloud-specific policy are not proven by a declaration. |
| Medium | V-259869 / SRG-NET-000391-CLD-000115 | IaaS must continuously monitor outbound communications to systems/enclaves for unusual or unauthorized activity. | Partially checkable | GCP `42ba38a3-0a52-4ede-9f86-f3e3e760e949` (Terraform), `6ca4dba2-7c6b-46c5-b49d-d20e3460e4bf` (Ansible), for egress; AWS `084f38a8-9257-40b6-9618-1565a44f60b4` (Terraform), OCI `b06ce406-b386-4330-9f6a-c4377c468ce7` (Terraform), `cbf8d8b6-11e6-433e-af46-14044e5c22c3` (Ansible), Azure `fd738131-1af9-41b6-9a18-419cce20244c` (Terraform), direction unresolved; informational review. | Source requires outbound interface filters and continuous monitoring; destination authorization, operational behavior, and applicable resource semantics are not established. |

Archive targets and mirror XCCDFs for these entries are listed in the Cloud
row of the [guide summary](#guide-summary) and in [`source-manifest.json`](source-manifest.json).
The original inventory row's “partially checkable” label means only that a
requirement has a possible configuration aspect; it does not satisfy this
implementation gate.
