# # Detecting AI-Generated Attack Tooling: Active Directory Enumeration Detection Engineering Brief
### Meridian Trust Financial Services — GRC Portfolio Project

**Scenario trigger:** Researchers reported a hacker using an AI-generated PowerShell script to enumerate an entire Active Directory environment — every user, computer, and domain — compiling the results into a clean report in a fraction of the time manual reconnaissance would take.

This project treats that finding as the basis for a detection engineering brief: how to detect AD enumeration behavior regardless of how the tooling that produced it was built, mapped to MITRE ATT&CK.

> This is a portfolio exercise built around a fictional company and a real-world reporting pattern. It is meant to demonstrate detection engineering and documentation ability, not to represent an actual incident at a real organization.

---

## Table of Contents
1. [Why This Matters](#why-this-matters)
2. [Threat Model](#threat-model)
3. [MITRE ATT&CK Mapping](#mitre-attck-mapping)
4. [Detection Logic](#detection-logic)
5. [Worked Example: Detecting the Enumeration in Meridian Trust's Environment](#worked-example-detecting-the-enumeration-in-meridian-trusts-environment)
6. [Response Playbook](#response-playbook)
7. [Limitations & False Positive Considerations](#limitations--false-positive-considerations)
8. [Framework Mapping](#framework-mapping)
9. [Repository Structure](#repository-structure)

---

## Why This Matters

Active Directory enumeration is not a new technique. What has changed is the barrier to entry. An AI-generated script can now produce, in minutes, a working enumeration tool that previously required either custom development or familiarity with an established offensive framework. That lowers the skill floor for the reconnaissance phase of an intrusion without changing the underlying behavior on the wire or in the logs.

The practical implication for detection engineering: the assumption that a competent-looking attack implies a skilled or well-resourced attacker is now less reliable than it was. Detection built around known tool signatures (specific script hashes, known frameworks) will miss a purpose-generated variant. Detection built around the *behavior* — what enumeration looks like against Active Directory regardless of the tool producing it — holds up better.

This brief is written on that basis: detect the behavior, not the tool.

---

## Threat Model

**Objective of the activity:** An adversary with an initial foothold (compromised credential, phished workstation, exposed service) uses a script — AI-generated or otherwise — to enumerate the AD environment: every user account, every computer object, group memberships, domain trusts, and privileged accounts. The output is typically compiled into a structured report that shortcuts the manual reconnaissance work an attacker would otherwise need to do by hand.

**Why this stage matters:** AD enumeration is a Discovery-phase activity that sits between initial access and lateral movement or privilege escalation. It is one of the few points in an intrusion where the attacker's activity is loud by nature — a full domain enumeration touches a large number of objects in a short window — which makes it a high-value detection point if instrumented correctly, even when everything upstream (initial access) was missed.

**Assumptions:**
- The activity originates from a standard domain-joined endpoint or a compromised service account, not necessarily a domain controller.
- The tooling may be PowerShell-native (`Get-AD*` cmdlets, `ADSISearcher`), may use raw LDAP queries, or may use a known framework (BloodHound/SharpHound-style collection). The detection logic below is written to catch the behavior across all three, since assuming PowerShell-only misses framework-based variants.
- AI-generated tooling is assumed to functionally resemble hand-written enumeration scripts; the detection value is in not needing to distinguish the two.

---

## MITRE ATT&CK Mapping

| Technique | ID | Relevance |
|---|---|---|
| PowerShell | T1059.001 | Likely execution vector for the enumeration script itself |
| Account Discovery: Domain Account | T1087.002 | Enumerating every user account in the domain |
| Remote System Discovery | T1018 | Enumerating every computer object |
| Permission Groups Discovery: Domain Groups | T1069.002 | Enumerating group memberships, identifying privileged groups |
| Domain Trust Discovery | T1482 | Mapping domain/forest trust relationships |
| Domain Groups | T1069 | Broader group enumeration parent technique |
| Command and Scripting Interpreter | T1059 | Parent technique for the execution method |

**Tactic:** Discovery (TA0007) — the intrusion phase this activity sits within.

---

## Detection Logic

Detection is built around volume and pattern, not signature. A single `Get-ADUser` query is normal administrative activity; hundreds of sequential queries against every object class in a domain, from a single source in a short window, is not.

### 1. Volume-based LDAP query detection
```
Trigger: single source (host or account) issues LDAP search queries
         against >X% of domain objects (users, computers, or groups)
         within a Y-minute window.

Suggested baseline: >500 distinct object queries within 10 minutes
                     from a source that is not a domain controller,
                     monitoring tool, or known IAM/SIEM service account.

Data source: Windows Security Event Log 4662 (object access) on
             domain controllers, or LDAP query logging if enabled.
```

### 2. PowerShell AD cmdlet abuse
```
Trigger: sequential execution of Get-ADUser, Get-ADComputer,
         Get-ADGroup, Get-ADGroupMember, Get-ADTrust (or equivalent
         ADSISearcher/DirectorySearcher calls) against broad or
         wildcard filters (e.g. -Filter *) rather than scoped queries,
         from a non-administrative endpoint or outside change-managed
         admin activity windows.

Data source: PowerShell Script Block Logging (Event ID 4104),
             Module Logging (Event ID 4103), Sysmon Event ID 1
             (process creation) correlated to powershell.exe /
             pwsh.exe with AD module imports.
```

### 3. Known enumeration framework signatures (secondary layer)
```
Trigger: process or network behavior consistent with SharpHound/
         BloodHound collection methods — high-volume SAMR and LDAP
         calls in combination, plus outbound writes to a single
         local file shortly before that file is compressed or
         staged for exfiltration.

Data source: Sysmon Event ID 11 (file create), EDR process telemetry.

Note: this layer is intentionally secondary. Relying on it alone
would miss the AI-generated / custom-script case that motivated
this brief.
```

### 4. Correlation rule (recommended primary alert)
```
Alert when (1) OR (2) fires AND is followed within 30 minutes by:
  - a large single-file write (consistent with a compiled report/output), OR
  - an outbound connection to an external destination not on the
    approved egress allow-list

This correlation reduces noise from legitimate bulk AD administration
(which rarely compiles output into a single file for exfiltration)
while still catching both hand-written and AI-generated variants.
```

---

## Worked Example: Detecting the Enumeration in Meridian Trust's Environment

**Scenario:** A Meridian Trust employee's laptop is compromised via a phishing email. The attacker, using an AI-generated PowerShell script, runs a full AD enumeration sweep to identify privileged accounts and map the domain before attempting lateral movement.

**T+0 to T+8 minutes:** The script executes `Get-ADUser -Filter *`, `Get-ADComputer -Filter *`, `Get-ADGroup -Filter *`, and `Get-ADGroupMember` against every group returned, followed by `Get-ADTrust -Filter *`. This generates several hundred distinct LDAP queries against the domain controller in under 10 minutes, from a standard user workstation that has never previously queried AD at this volume.

**T+8 minutes:** Detection rule (1), volume-based LDAP query detection, fires — the source host has queried a number of objects well above the 500-query/10-minute baseline, and it is not a recognized IAM tool or DC.

**T+9 minutes:** Detection rule (2) fires independently — PowerShell Script Block Logging shows sequential `Get-AD*` cmdlets with wildcard filters, executed outside any change-managed administrative window, from a workstation with no prior history of AD administration.

**T+10 minutes:** The correlation rule (4) confirms both signals fired within the same short window from the same host, and Sysmon shows the script writing its compiled output to a single local file moments later. Alert severity is escalated automatically rather than left for a human to notice two separate medium-priority alerts and connect them manually.

**T+12 minutes:** SOC analyst receives a single correlated alert (not two disconnected ones), isolates the host via EDR, and begins the response playbook below. The enumeration is caught roughly 12 minutes after it began, before any exfiltration or lateral movement is observed.

**What this exercise is meant to show:** individually, rules (1) and (2) are useful but noisy; the correlation layer is what makes the alert actionable rather than something an analyst has to piece together from two separate tickets — and none of the detection logic depended on recognizing the specific script as "AI-generated" or matching it to a known signature.

---

## Response Playbook

1. **Isolate** the source host via EDR — network isolation, not full shutdown, to preserve volatile evidence.
2. **Identify scope** — pull the full list of objects queried (from LDAP/4662 logs) to understand exactly what the attacker now knows about the environment. Treat every enumerated privileged account and admin group as having elevated compromise risk even if no further activity is observed.
3. **Credential hygiene** — force password resets and session revocation for any account whose credentials were used to run the script, and for any account flagged as privileged that was returned in the enumeration output, on the assumption the attacker now has a target list even if they have not acted on it yet.
4. **Hunt for follow-on activity** — check for lateral movement attempts (T1021), use of enumerated credentials, or access to systems identified via the trust/domain mapping, in the hours following the enumeration.
5. **Preserve evidence** — retain the compiled output file if recoverable, script block logs, and the correlation alert data for the post-incident write-up.
6. **Notify** per Meridian Trust's incident classification — AD enumeration with confirmed compromise of a corporate endpoint is treated as at minimum a Sev 2 security incident given the reconnaissance value to the attacker, escalated to Sev 1 if any privileged account shows signs of subsequent use.

---

## Limitations & False Positive Considerations

- **Legitimate bulk AD activity** — IAM tooling, HR system syncs, and scheduled compliance audits can generate high-volume AD queries. These sources should be explicitly allow-listed by service account and by expected schedule, not excluded by broad time-of-day rules, since attackers are not obligated to operate outside business hours.
- **New administrators** — a genuinely new AD administrator running broad queries while learning the environment can resemble this pattern. The correlation with a compiled single-file output narrows this considerably, since routine administration rarely produces that artifact.
- **Detection coverage assumes logging is enabled** — Script Block Logging and Module Logging are not on by default in many environments. This brief assumes they are enabled; where they are not, detection rule (1), based on domain controller-side LDAP/4662 logging, becomes the primary layer rather than a secondary one.
- **This is a detection design exercise, not a validated production ruleset.** Thresholds (500 queries/10 minutes, 30-minute correlation window) are starting points that would need tuning against a specific environment's actual AD administration baseline before deployment.

---

## Framework Mapping

| Control Area | MITRE ATT&CK | NIST CSF 2.0 | ISO/IEC 27001:2022 |
|---|---|---|---|
| Discovery-phase detection | TA0007 (Discovery) | DE.CM-01, DE.AE-02 | A.8.16 |
| Logging and monitoring coverage | — | DE.CM-01 | A.8.15, A.8.16 |
| Incident response and containment | — | RS.MA-01, RS.MI-01 | A.5.24, A.5.26 |
| Privileged account hygiene post-incident | T1087.002 (as mitigated control) | PR.AA-05 | A.5.18, A.8.2 |

---

## Repository Structure

```
ad-enumeration-detection-brief/
├── README.md                          (this file)
├── docs/
│   ├── mitre-attck-mapping.md
│   └── framework-mapping.md
├── detection-rules/
│   ├── ldap-volume-detection.md       Rule (1), pseudocode + tuning notes
│   ├── powershell-cmdlet-abuse.md     Rule (2), pseudocode + tuning notes
│   └── correlation-rule.md            Rule (4), the primary recommended alert
└── worked-examples/
    └── meridian-trust-timeline.md      T+0 to T+12 minute walkthrough above, standalone
```

---

*Part of the Meridian Trust Financial Services GRC portfolio. See also: [vulnerability management SOP](../vulnerability-management-sop), [TPRM vendor assessment toolkit](../tprm-vendor-assessment), [open-source dependency risk assessment](../open-source-dependency-risk).*
