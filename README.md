# Detecting AI-Generated Attack Tooling: Active Directory Enumeration Detection Engineering Brief
### Meridian Trust Financial Services — GRC Portfolio Project

This document sets out a detection engineering approach for Active Directory enumeration, prompted by reporting on a hacker who used an AI-generated PowerShell script to enumerate an entire AD environment — every user, computer, and domain object — and compiled the output into a report in a fraction of the time manual reconnaissance would take.

The scenario and the organization named throughout, Meridian Trust Financial Services, are fictional. The document is written as internal security documentation would be, for the purpose of demonstrating the underlying detection engineering and audit reasoning.

---

## Contents
1. [Background](#background)
2. [Threat Model](#threat-model)
3. [MITRE ATT&CK Mapping](#mitre-attck-mapping)
4. [Detection Logic](#detection-logic)
5. [Worked Example](#worked-example)
6. [Response Playbook](#response-playbook)
7. [Limitations](#limitations)
8. [Framework Mapping](#framework-mapping)
9. [Repository Structure](#repository-structure)

---

## Background

Active Directory enumeration is not a new technique; it is one of the more established activities in the discovery phase of an intrusion, and it has been well documented for years. What is changing is the cost of producing the tooling. A script that once took working knowledge of the AD schema and some development time can now be generated on request. The behavior it produces once run is largely unchanged.

That has one practical consequence for detection work: signature and tool-based detection was never a strong control for this technique, and it is weaker still now. A rule written to catch a specific known script, or a specific known framework, will not catch a purpose-generated variant with different hashes and no prior reputation. The only durable approach is to detect the behavior against Active Directory itself — volume, query pattern, and sequence — independent of what produced it.

This brief was written on that basis.

---

## Threat Model

The activity under consideration begins after an adversary already has a foothold in the environment, typically a compromised endpoint or a compromised account, and precedes lateral movement or privilege escalation. The objective is straightforward: build a complete picture of the domain — every user account, every computer object, group membership, privileged accounts, and trust relationships — without the time cost of doing so manually.

Three assumptions underpin the detection logic that follows:

First, the enumeration may be carried out through native PowerShell AD cmdlets, through raw LDAP or ADSI queries, or through an established collection framework. Detection scoped to PowerShell alone would miss the other two.

Second, the source of the activity is ordinarily a standard workstation or a compromised service account, not a domain controller, which is itself a useful signal — domain controllers querying themselves at volume is expected; a workstation doing the same is not.

Third, no attempt is made in this brief to distinguish AI-generated tooling from hand-written tooling at the point of detection. The premise of the exercise is that this distinction is not available to a defender in practice, and building detection that depends on it would be building on a false premise.

---

## MITRE ATT&CK Mapping

| Technique | ID | Relevance |
|---|---|---|
| PowerShell | T1059.001 | Likely execution vector for the enumeration |
| Account Discovery: Domain Account | T1087.002 | Enumeration of user accounts across the domain |
| Remote System Discovery | T1018 | Enumeration of computer objects |
| Permission Groups Discovery: Domain Groups | T1069.002 | Enumeration of group membership, identification of privileged groups |
| Domain Trust Discovery | T1482 | Mapping of domain and forest trust relationships |
| Command and Scripting Interpreter | T1059 | Parent technique for the execution method |

Tactic: Discovery (TA0007).

---

## Detection Logic

### Volume-based query detection

A single administrative query against Active Directory is unremarkable. Several hundred sequential queries against a majority of objects in the domain, issued by a single source within a short window, is not administrative behavior under any normal circumstance.

Suggested baseline: more than 500 distinct object queries within a 10-minute window, from a source that is not a domain controller, a recognized identity management tool, or a monitoring service account.

Source: Windows Security Event Log 4662, or LDAP query logging where enabled, collected from domain controllers.

### PowerShell cmdlet pattern detection

Sequential use of `Get-ADUser`, `Get-ADComputer`, `Get-ADGroup`, `Get-ADGroupMember`, or `Get-ADTrust` against broad or unfiltered scope (`-Filter *`), issued from a non-administrative endpoint or outside a change-managed maintenance window, is treated as anomalous regardless of the specific script producing it.

Source: PowerShell Script Block Logging (Event ID 4104), Module Logging (Event ID 4103), and Sysmon process creation events correlated to PowerShell processes with AD module activity.

### Framework-signature detection, secondary layer

Collection-tool signatures — high-volume LDAP and SAMR calls in combination, followed by a large local file write and subsequent compression — remain a useful secondary layer. They are deliberately not the primary layer, because relying on them exclusively would fail against exactly the case this brief is concerned with.

### Correlation rule

The recommended primary alert fires when either of the first two rules is followed, within thirty minutes, by a large single-file write consistent with a compiled report, or by an outbound connection to a destination outside the approved egress list. This reduces false positives from legitimate bulk administration, which rarely produces a compiled output file for transfer, while still catching both conventional and AI-generated tooling.

---

## Worked Example

A Meridian Trust employee's workstation is compromised through a phishing email. The attacker runs an AI-generated PowerShell script to enumerate the domain before attempting lateral movement.

Within the first eight minutes, the script issues `Get-ADUser -Filter *`, `Get-ADComputer -Filter *`, `Get-ADGroup -Filter *`, membership queries against every group returned, and a domain trust query. This produces several hundred distinct LDAP queries against the domain controller from a workstation with no prior history of AD administration at this volume.

At the eight-minute mark, the volume-based detection rule fires. At nine minutes, the PowerShell cmdlet detection rule fires independently, based on the sequential wildcard queries captured in Script Block Logging. At ten minutes, the correlation rule confirms both signals originated from the same host within the same window, and Sysmon shows the script writing its output to a single local file shortly afterward. The alert is escalated automatically rather than left for an analyst to notice two separate medium-severity tickets and connect them.

At twelve minutes, the SOC analyst receives one correlated alert, isolates the host, and begins the response playbook below. The enumeration is identified roughly twelve minutes after it began, ahead of any observed exfiltration or lateral movement.

The value of the correlation layer is not in either rule individually — both would generate noise on their own — but in converting two disconnected signals into a single actionable alert, without any part of the logic depending on recognizing the script as AI-generated or matching it against a known signature.

---

## Response Playbook

1. Isolate the source host through EDR, using network isolation rather than shutdown, to preserve volatile evidence.
2. Establish scope by pulling the full list of objects queried from LDAP and Event 4662 logs, so the extent of what the attacker now knows about the environment is understood precisely rather than assumed.
3. Reset credentials and revoke sessions for the account used to run the script, and for any privileged account returned in the enumeration output, on the working assumption that the attacker now holds a target list even before further activity is confirmed.
4. Hunt for follow-on activity — lateral movement attempts, use of enumerated credentials, or access to systems identified through the trust mapping — over the following hours.
5. Preserve the compiled output file where recoverable, along with script block logs and correlation alert data, for the post-incident record.
6. Classify and notify according to Meridian Trust's incident procedure. AD enumeration with confirmed endpoint compromise is treated as a Severity 2 incident at minimum, given the reconnaissance value delivered to the attacker, and escalated to Severity 1 if any privileged account shows evidence of subsequent use.

---

## Limitations

Legitimate bulk AD activity — identity management tooling, HR synchronization jobs, scheduled compliance audits — can produce query volumes similar to those described here. These sources should be excluded by known service account and expected schedule, not by time-of-day assumptions, since an attacker has no reason to operate only during business hours.

A newly appointed administrator learning the environment can also produce a broadly similar pattern. The correlation with a compiled output file narrows this considerably, as routine administrative work rarely produces that artifact.

The detection logic assumes Script Block Logging and Module Logging are enabled. In environments where they are not, the volume-based rule against domain controller logs becomes the primary detection layer rather than a secondary one, and coverage should be assessed accordingly.

The thresholds proposed here — 500 queries within ten minutes, a thirty-minute correlation window — are starting points, not validated production values. They would need to be tuned against a given environment's actual administrative baseline before deployment.

---

## Framework Mapping

| Control Area | MITRE ATT&CK | NIST CSF 2.0 | ISO/IEC 27001:2022 |
|---|---|---|---|
| Discovery-phase detection | TA0007 | DE.CM-01, DE.AE-02 | A.8.16 |
| Logging and monitoring coverage | — | DE.CM-01 | A.8.15, A.8.16 |
| Incident response and containment | — | RS.MA-01, RS.MI-01 | A.5.24, A.5.26 |
| Privileged account hygiene, post-incident | T1087.002 | PR.AA-05 | A.5.18, A.8.2 |

---

## Repository Structure

```
ad-enumeration-detection-brief/
├── README.md
├── docs/
│   ├── mitre-attck-mapping.md
│   └── framework-mapping.md
├── detection-rules/
│   ├── ldap-volume-detection.md
│   ├── powershell-cmdlet-abuse.md
│   └── correlation-rule.md
└── worked-examples/
    └── meridian-trust-timeline.md
```

---

Part of the Meridian Trust Financial Services GRC portfolio. Related work: vulnerability management SOP, TPRM vendor assessment toolkit, open-source dependency risk assessment.

