# Control inventory

Assessment date: 2026-12-30.

The machine-readable inventory is [`control-inventory.csv`](control-inventory.csv).
It contains 854 enumerated controls from all six XCCDF documents: 694 classified
as partially checkable and 160 as manual/runtime. The CSV does not contain
statistically checkable entries: no Terraform resource/provider or Ansible
module/property was verified from the source text for a complete static
finding.

**Source status:** The official Cyber Exchange download host
(`dl.dod.cyber.mil` and `public.cyber.mil`) could not be resolved or fetched
from this environment. The `cyber.mil` / Cyber Exchange archive URLs are
recorded as the authoritative source target. The control rows were enumerated
from public copies of the named Manual XCCDF files. These copies are not a
byte-for-byte verification of the official zip archives and the official
archive downloads remain unverified. No row should be promoted to complete
coverage until the named archive has been downloaded and its XCCDF reconciled.

The repository does not include the downloaded XML or zip. The source manifest
records each candidate official archive, source filename and mirror used:
[`source-manifest.json`](source-manifest.json).

## Guide summary

| Guide | Version/release | Enumerated controls | Official source target | XCCDF used for enumeration |
|---|---|---:|---|---|
| Cloud Computing Mission Owner Network Security Requirements Guide | V1R2, Benchmark date 2024-12-20 | 9 | [Official archive URL](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Cloud_Computing_Mission_Owner_NET_SRG_V1R2.zip) | [XCCDF mirror](https://github.com/CyberSecDef/Cyber.Trackr.Live/blob/master/cyber.trackr.live/resources/data/stig/U_Cloud_Computing_Mission_Owner_NET_SRG_V1R2_Manual-xccdf.xml) |
| Network Infrastructure Policy STIG | V10R7, Benchmark date 2024-10-24 | 67 | [Official archive URL](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Network_Infrastructure_Policy_V10R7_STIG.zip) | [XCCDF mirror](https://github.com/CyberSecDef/Cyber.Trackr.Live/blob/master/cyber.trackr.live/resources/data/stig/U_Network_Infrastructure_Policy_STIG_V10R7_Manual-xccdf.xml) |
| Network Device Management Security Requirements Guide | V5R5, Benchmark date 2026-07-01 | 99 | [Official archive URL](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_NDM_V5R5_SRG.zip) | [XCCDF mirror](https://github.com/CyberSecDef/Cyber.Trackr.Live/blob/master/cyber.trackr.live/resources/data/stig/U_NDM_SRG_V5R5_Manual-xccdf.xml) |
| Red Hat Enterprise Linux 9 STIG | V2R10, Benchmark date 2026-09-30 | 445 | [Official archive URL](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_RHEL_9_V2R10_STIG.zip) | [XCCDF mirror](https://github.com/zcook44/checkmate/blob/main/benchmarks/U_RHEL_9_STIG_V2R10_Manual-xccdf.xml) |
| Kubernetes STIG | V2R6, Benchmark date 2026-04-01 | 92 | [Official archive URL](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Kubernetes_V2R6_STIG.zip) | [XCCDF mirror](https://github.com/CyberSecDef/Cyber.Trackr.Live/blob/master/cyber.trackr.live/resources/data/stig/U_Kubernetes_STIG_V2R6_Manual-xccdf.xml) |
| Database Security Requirements Guide | V4R6, Benchmark date 2026-09-30 | 142 | [Official archive URL](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Database_V4R6_SRG.zip) | [XCCDF mirror](https://github.com/CyberSecDef/Cyber.Trackr.Live/blob/master/cyber.trackr.live/resources/data/stig/U_Database_SRG_V4R6_Manual-xccdf.xml) |

The release date in the CSV is the XCCDF status date or benchmark plain-text
release field. The mirror date and official archive status are not
independently compared here.

## CSV fields

Each row records the guide, full version/release label, control identifier,
rule identifier, rule version, severity, title, concise requirement,
classification, rationale, official archive target, XCCDF filename and mirror,
and source verification status. The concise requirement is the XCCDF rule
title. The classification is intentionally conservative:

* **Statically checkable**: not assigned in this inventory.
* **Partially checkable**: source text contains an implementation or
  configuration observable, but no exact provider/module/property, supported
  version, missing/unknown behavior, runtime state or approved exception is
  established.
* **Manual/runtime**: policy, organizational, topology, vendor, deployed-state
  or operational evidence is required.
* **Out of scope**: not assigned because no repository scope for physical
  network devices or deployed systems was verified.

An IaC finding or a clean scan is not a compliance determination. The CSV
preserves the full control title but does not claim that title is fully
observable in static code.

## Verified example entries

These entries are present in the enumerated XCCDF mirrors and are not
invented. Their exact source-text details should be rechecked against the
official zip before implementation.

| Identifier | Title | Source | Classification |
|---|---|---|---|
| V-259863 | The Infrastructure as a Service (IaaS)/Platform as a Service (PaaS) must implement a security stack that restricts traffic flow inbound and outbound between the IaaS and the Boundary Cloud Access Point (BCAP) or Internal Cloud Access Point (ICAP) connection. | [Official target](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Cloud_Computing_Mission_Owner_NET_SRG_V1R2.zip) | Partially checkable |
| V-251338 | An Intrusion Detection and Prevention System (IDPS) must be deployed to monitor all unencrypted traffic entering and leaving the enclave. | [Official target](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Network_Infrastructure_Policy_V10R7_STIG.zip) | Manual/runtime |
| V-202074 | The network device must terminate all network connections associated with a device management session at the end of the session, or the session must be terminated after five minutes of inactivity except to fulfill documented and validated mission requirements. | [Official target](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_NDM_V5R5_SRG.zip) | Manual/runtime |
| V-258039 | RHEL 9 Bluetooth must be disabled. | [Official target](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_RHEL_9_V2R10_STIG.zip) | Partially checkable |
| V-242421 | Kubernetes Controller Manager must have the SSL Certificate Authority set. | [Official target](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Kubernetes_V2R6_STIG.zip) | Partially checkable |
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
order by XCCDF severity (High before Medium). The first batch adds two
informational GCP firewall logging review queries mapped to the observable
portions of V-259868 and V-259869. They do not determine compliance or prove
the firewall is in scope. No other Cloud control has an implemented query.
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
| High | V-259863 / SRG-NET-000205-CLD-000085 | IaaS/PaaS must restrict inbound and outbound traffic between IaaS/PaaS and the BCAP/ICAP connection. | Partially checkable | None | Source check requires architecture and distinguishes Impact Level 2 from dedicated infrastructure levels 4–5. No provider or resource for boundary attachment, traffic policy, or applicability is established. |
| High | V-259864 / SRG-NET-000205-CLD-000090 | Internet-facing mission applications must traverse CAP and VDSS before communicating with the internet. | Partially checkable | None | No provider resource or property establishes app exposure and route through CAP/VDSS; exemptions depend on SaaS and CSP control. |
| High | V-259867 / SRG-NET-000383-CLD-000105 | IaaS/PaaS mission owner must configure IDPS protecting DoD VMs, services, and applications. | Partially checkable | None | Source calls for SLA/architecture evidence, monitor placement, scope, and an encrypted connection to CSSP. No product/provider/module mapping is established. |
| High | V-259870 / SRG-NET-000580-CLD-000070 | IaaS/PaaS must use certificate path validation so revoked user/machine credentials cannot establish sessions. | Partially checkable | None | OCSP/CRLDP configuration alone cannot prove effective revocation enforcement or session behavior; no provider/module representation or version is established. |
| High | V-259871 / SRG-NET-000580-CLD-000075 | IaaS/PaaS must use DoD-approved OCSP responder or CRL for PKI authentication. | Partially checkable | None | Approved responder list, user scope, PKI/session integration, and provider property are not established. Source also specifies CAC/PKI and Impact Level-specific details. |
| Medium | V-259865 / SRG-NET-000205-CLD-000095 | IaaS/PaaS must configure ACAS or qualifying scanning and communicate flaw remediation data to CSSP. | Partially checkable | None | An IP address could be declared, but source also requires qualifying scan/reporting behavior and CSSP communication. No applicable resource/module or version is established. |
| Medium | V-259866 / SRG-NET-000205-CLD-000100 | IaaS/PaaS must maintain separation of management and data traffic. | Partially checkable | None | Logical separation requires identifying the management/data planes and effective architecture; no resource model/provider is established. SaaS is excluded by source check. |
| Medium | V-259868 / SRG-NET-000390-CLD-000110 | IaaS/PaaS must continuously monitor and protect inbound communications for unusual or unauthorized activity. | Partially checkable | `42ba38a3-0a52-4ede-9f86-f3e3e760e949` (Terraform), `6ca4dba2-7c6b-46c5-b49d-d20e3460e4bf` (Ansible), for ingress only; informational review. | Source requires appropriate inbound ACL/filter detection and continuous monitoring; event behavior, coverage, and cloud-specific policy are not proven by a declaration. |
| Medium | V-259869 / SRG-NET-000391-CLD-000115 | IaaS must continuously monitor outbound communications to systems/enclaves for unusual or unauthorized activity. | Partially checkable | `42ba38a3-0a52-4ede-9f86-f3e3e760e949` (Terraform), `6ca4dba2-7c6b-46c5-b49d-d20e3460e4bf` (Ansible), for egress only; informational review. | Source requires outbound interface filters and continuous monitoring; destination authorization, operational behavior, and applicable resource semantics are not established. |

Archive targets and mirror XCCDFs for these entries are listed in the Cloud
row of the [guide summary](#guide-summary) and in [`source-manifest.json`](source-manifest.json).
The original inventory row's “partially checkable” label means only that a
requirement has a possible configuration aspect; it does not satisfy this
implementation gate.
