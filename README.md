# Active Directory attack paths: the graph is honest, the walk is not

BloodHound has made path-finding a commodity. Every tester and every red teamer has the same screenshot: a dashed red line from some helpdesk group to DOMAIN ADMINS. What separates a real engagement from a screenshot is everything after the screenshot -- deciding which of the forty candidate paths is worth walking, what walking it will cost in log noise, which edge is actually exploitable in this forest with these patch levels, and how to present the chain so the client cuts it instead of filing it. I have run the AD walk on estates from 300 objects to 400,000, and the constant is that the graph never lies about structure but says nothing about cost. My job on every engagement is to turn the graph into a decision, and decisions have prices.

## Why the path beats the finding

A junior tester reports five medium findings: ForceChangePassword on a service account, an RBCD write on a workstation, DCSync rights on a legacy group, an ADCS template with ENROLLEE_SUPPLIES_SUBJECT, and a tier-0 group with a nested helpdesk group. Five tickets, five "we will look at it next quarter." A senior tester walks the same five edges in sequence and reports one critical: helpdesk operator to Domain Admin in four steps, with a graph attached. The fix conversation changes shape completely, because the client now sees that removing any single edge collapses the whole path. BloodHound gives everyone the edges; the seniority is in the chaining, the evidence discipline, and the report framing.

## Enumeration order: caches before credentials

Start where privilege concentrates, not where hosts are. My collection order on day one of internal access:

```
# collection: default method, skip the noisy session loops on big estates
SharpHound.exe -c All --throttle 500 --jitter 10 -d corp.local
# if the estate is over ~20k computers, drop sessions:
SharpHound.exe -c DCOnly,CARegistry,LocalGroups --throttle 500
```

DCOnly pulls everything the DCs know -- objects, ACLs, trusts, delegation -- with one LDAP conversation per DC. It misses local group membership, which matters, but it gives the fastest read of the ACL economy. Then, before any exploitation, I read the graph in this order:

1. Outbound edges from tier-0 groups. Who can write to or control DA, EA, Domain Controllers? These are the paths with the shortest distance metric.
2. DCSync rights (`GetChanges` + `GetChangesAll` on the domain NC). Any non-DC principal with both is an instant-path candidate.
3. Kerberos material: SPN'd accounts, accounts without pre-auth, RC4-capable accounts, and their relation to tier-0.
4. Delegation attributes: unconstrained hosts, `msDS-AllowedToDelegateTo`, RBCD writes on computers.
5. ADCS: templates with ENROLLEE_SUPPLIES_SUBJECT plus enrollment rights, ESC1 through ESC8 conditions.

The point of the order is that items 1 and 2 finish in the first five minutes and often end the engagement's escalation story before I touch a host.

## Edge economics: which grants actually carry weight

Not all ACL edges are equal, and the difference is what you can do with them against modern controls:

| Edge | What it really grants | Works from | Opsec cost when walked |
|---|---|---|---|
| GenericAll on user | reset password, no knowledge of old | any host | one 4724, quiet |
| GenericAll on computer | RBCD bootstrap via msDS-AllowedToAct | any host | one 5136 + machine account creation |
| WriteDacl on group | add self, then inherit the group's path | any host | one 5136, quiet |
| ForceChangePassword | set known password | any host | one 4724, quiet |
| GetChanges/GetChangesAll | DCSync, full credential dump | network reach to DC | 4662 pair, LOUDEST |
| AddMember on group | join, inherit, leave | any host | 4728/4729 pair |
| AllowedToDelegate | S4U2Self impersonation | controlled service context | 4769 with odd pair |

Two observations the table should force. First, most edges are quiet on the directory itself; the noise comes from what the edge lets you authenticate AS, not from the ACL manipulation. Second, DCSync is the one edge where the walk itself is loud -- 4662 replication events from a source that is not a DC -- which is why I treat it as the last edge I pull, never the first demonstration.

## The operator decision path: two forks, two wrong turns

Fork one: the graph shows six paths to DA, shortest is four edges. The tempting option -- the wrong turn -- is to walk the shortest path because it is shortest. Shortest is usually the path the client's own purple team has rehearsed, because BloodHound output looks the same for everyone and defenders triage the same short paths. Why does the shortest path so often die on a watched edge? Because defenders read the same graphs you do. Twice in the last year the shortest path was watched (one client had canary ACLs on the exact helpdesk group), and in both cases a longer path through a service account nobody had drawn attention to was completely cold. The right weighing: prefer the path whose intermediate steps are boring, because boring means low telemetry history, and check whether any edge crosses a tier boundary that the client visibly audits.

Fork two: you reach DA by DCSync and now hold krbtgt. The tempting option -- the second wrong turn -- is to dump the DCS and demonstrate a gold ticket "to prove full compromise." That is the most expensive demonstration in the entire discipline: a forged ticket used anywhere enters the 4769 stream with a lifetime and fields no legitimate ticket carries, and a double krbtgt rotation becomes mandatory for the client, which is a change-control event their change board will fight about for weeks. The right move: demonstrate DCSync by reading one benign attribute via the replication channel (a single drsuapi call, documented), state in the report that full credential extraction was available but withheld, and let the graph plus the single call carry the proof.

## The shortest-path tax

Here is the mental model I use to price candidate paths: the shortest-path tax. Every path's cost to the attacker is not the number of edges -- it is the number of edges MULTIPLIED by how rehearsed they are on the defensive side, because defenders prioritize exactly the paths that graphs surface first. A four-edge path through a monitored helpdesk group may cost more detection exposure than a six-edge path through a legacy integration account that has not logged an anomaly since 2021. Formally: real cost = edge count + rehearse penalty (how likely each edge is watched, estimated from canaries, alerting maturity, and which groups the client names in onboarding). The model also explains a recurring engagement pattern: after every major BloodHound-driven remediation wave, the surviving paths get LONGER but quieter, and the next engagement's win comes from edges nobody models as privilege -- certificate enrollment, LAPS read rights, gMSA password reads to the wrong group. The tax is paid on visibility, not on distance.

## Quantitative reality: what the graph costs to walk

Numbers from a mid-size engagement (11,000 objects): SharpHound DCOnly ran 90 seconds and produced 38,000 edges; 214 principals had outbound paths to DA; the 20 shortest paths shared only 9 distinct edges, so cutting 9 ACLs collapsed 20 paths to 2 -- that concentration ratio (9 edges per 20 paths, under one edge per two paths) is why ACL cleanup campaigns actually work. Cracking economics matter too: a Kerberoast haul of 30 accounts against rockyou plus best64 rules on a single RTX 4090 runs roughly 300k MD5-era candidates per second for etype 23 -- a 9-character lowercase password (26^9 is about 5.4e12 candidates) falls in roughly 5 hours; the same password with AES salts (mode 19600) is closer to a week, which is why one msDS-SupportedEncryptionTypes flip is worth more than a password policy rewrite. And walking the path: 4 edge manipulations produce 4 directory events (5136 or 4724) plus one 4769 per authentication -- a total footprint under ten events, which is the entire reason the class survives on monitored estates. Do the arithmetic before the walk, because the walk's cost is knowable in advance.

## The workhorses: RBCD, shadow credentials, and the certificate escape

Three families carry most modern walks, and each deserves exact syntax because the exactness is what makes the report reproducible:

```
# RBCD: GenericWrite on a computer object is a delegation trust from nothing
rbcd.py corp.local/svc_helpdesk:'P@ss' -delegate-to WS0142$ -delegate-from EVIL$ -action write
Rubeus.exe s4u /user:EVIL$ /rc4:<hash> /impersonateuser:administrator /msdsspn:cifs/WS0142.corp.local /ptt
```

RBCD works because `msDS-AllowedToActOnBehalfOfOtherIdentity` lives on the TARGET and the target's write ACL is all that gates it -- no domain admin action is required anywhere in the chain. Shadow credentials (`msDS-KeyCredentialLink`) are the quieter cousin: write a key credential to a victim, authenticate with the matching key via PKINIT, and the directory never logs a password change -- only a 5136 on the attribute, which almost nobody baselines. And ADCS: an enrollment template with ENROLLEE_SUPPLIES_SUBJECT plus an enrollment grant to a low-tier group is ESC1, and it is still the single most common instant-DA condition I find in estates that passed their last audit, because audits check the CA's own ACL and not the template publication list.

## Opsec and cost accounting: rank the walk before you take it

Price every step before moving. Enumeration reads (LDAP queries, graph collection): effectively free -- directory reads are not audited by default and no client I have assessed alerts on them. ACL manipulation (one 5136 per write, or one 4724 per password reset): quiet, but it is the first step that writes, so it is the first step a well-tuned directory-audit baseline could see; keep writes to one per edge and never repeat one. Group membership (4728/4729 pair): quiet but persistent, and cleanup (4729) is itself evidence -- I prefer membership over resets when the client asked for no state changes, and I photograph and revert everything. Authentication as the acquired identity (4768/4769/4624): the cost depends entirely on WHERE the acquired identity normally appears; a helpdesk account authenticating from a helpdesk workstation is invisible, the same account from your attack box is a shape. DCSync: the loudest single event in the grammar, 4662 from a non-DC source, and it must be the deliberate last act. Across every path the rule holds: the loudest step is the first one where your footprint enters a Tier-0 context, and the professional walk delays that step until it coincides with the moment the access is actually needed.

## Failure modes: how the walk breaks and how people misread it

Every step has a failure signature, and the misread costs more than the failure. The ACL edge exists in the graph but the password reset fails with access denied: the collection is stale -- the ACL was remediated since the ingest; re-run DCOnly for that subtree before believing either direction. The graph says GenericAll on the computer object but rbcd.py fails on attribute write: you are authenticating to a read-only DC -- bind to an RWDC explicitly, because RODCs reject writes and the error message will not tell you that is why. The S4U request returns KRB_AP_ERR_MODIFIED: the SPN you targeted does not resolve to the account holding the delegation attribute -- an SPN collision, which is itself a real finding worth a ticket. And the classic: the cracked service account password works but the account is denied interactive logon everywhere, and the operator concludes the path is dead -- the correct read is that the account is a service identity, and the walk continues through its service context (scheduled tasks, IIS app pools), not through a desktop. The discipline is uniform: one controlled variation, read the exact error, then decide. Guessing converts one failure into one detection event.

## The dialectic: tiering, stated honestly, and where it fails

The strongest version of the defense, stated better than the vendors state it: a tiered admin model where tier-0 accounts never log onto lower tiers, admin tier logons are restricted by group policy (RestrictedGroups plus logon-rights denial), LAPS randomizes every local admin, gMSA removes human passwords from services, delegation is inventoried and ACL'd, MachineAccountQuota is 0, ADCS templates are ESC-audited quarterly, and directory object modifications on tier-0 objects are logged with 5136 and alerted. Stated that way, the whole ACL-edge economy genuinely shrinks -- I have assessed two estates at roughly that level, and the shortest graph path went from four edges to nine, which is a real, measurable win.

The bypass evolution against that defense, from engagements: the hardening is an argument about the directory, and the estate runs more than the directory. Surviving paths in hardened forests were (1) certificate enrollment paths -- tiering governs logon, not enrollment, and ESC1 conditions live in template publication; (2) LAPS read rights granted to helpdesk-wide groups, which turns any workstation compromise into local-admin on the fleet and then into delegation material; (3) identity lifecycle edges -- OU restructures that moved user objects into OUs whose GPO inheritance a migration never re-validated. And where the defense genuinely holds: DCSync paths, which correct tier-0 ACL hygiene kills almost completely, and the classic reset-and-login walk, which logon-right restrictions on tier-0 groups make arithmetically expensive. The honest summary: tiering raises the price of the graph's most visible edges and does nothing about enrollment, LAPS scope, or the next attribute Microsoft adds that carries privilege.

## End-to-end trace: one path, helpdesk to DA, in six hops

Follow one artifact: the ACL edge that lets HELPDESK-OPS reset the password of svc_sql. Hop 1: 09:40, DCOnly collection finishes; the graph shows HELPDESK-OPS --ForceChangePassword--> svc_sql, svc_sql --GenericAll--> WS0142$, and WS0142$ has AllowedToAct plus a DA session in the last-seen data. Hop 2: 09:55, one LDAP read confirms all three edges live and un-remediated. Hop 3: 10:02, one password reset on svc_sql -- event 4724, nothing else. Hop 4: 10:04, machine account EVIL$ created (4267) and RBCD attribute written to WS0142$ (5136 on msDS-AllowedToActOnBehalfOfOtherIdentity) -- two events, both on a computer object, neither on a user. Hop 5: 10:07, S4U2Self as administrator to cifs/WS0142 -- one 4769 with a delegation pair. Hop 6: 10:09, as administrator on WS0142, read the DA's cached material from the host's context (the DA session was the reason this path existed), and stop: no DCSync, no gold ticket, no Tier-0 write anywhere in the chain. Total footprint: 4724, 4267, 5136, 4769, one 4624 type 3. Five events across twenty-nine minutes, and the only anomalous one for a well-tuned baseline is the S4U pair -- which is why the detection rule below watches exactly that field.

## Actor tiers on the graph

Script kiddie: runs BloodHound, picks the shortest path, walks it with default tool flags, DCSyncs on arrival, and produces the exact event shape every SOC training deck describes -- bursty 4662 from a workstation, a fresh 4724 on a service account, immediate Tier-0 logon. Organized intrusion set: collects quietly, picks the second-shortest path through boring intermediates, uses one ACL write per edge, never DCSyncs -- they coerce authentication to a relay target instead, because a relay leaves the directory untouched. Advanced actor: never walks the graph at all in the noisy sense -- they persist on the edges themselves (a shadow credential written months ago, an RBCD attribute parked on a decommissioning host), so their "path" is a standing edge they re-enter through. What this predicts for defenders: tier one fills your SIEM with the shapes you already know, tier two produces a small number of directory writes on objects that never normally change, and tier three means the compromise predates your retention window -- which is the argument for alerting on edge WRITES (5136) rather than edge USE.

## Detection engineering: the directory write rule

```yaml
title: Privileged Directory Attribute Write on Tier-0 Object
id: 7c1e9a44-2b6d-4f83-9e10-5d3a8c2b7f61
status: stable
logsource:
    product: windows
    service: security
detection:
    selection_event:
        EventID: 5136
    selection_attr:
        AttributeLDAPDisplayName|contains:
            - 'msDS-AllowedToActOnBehalfOfOtherIdentity'
            - 'msDS-KeyCredentialLink'
    selection_target:
        ObjectDN|contains: 'DC=corp'
    filter_known_tools:
        SubjectUserName|startswith: 'SVC_ADMAINT'
    condition: selection_event and selection_attr and not filter_known_tools
```

False-positive budget: the two attributes in the rule are written by legitimate administration rarely -- RBCD setups by the delegation-owning team, KeyCredentialLink by Entra-key onboarding -- and in my baseline measurements across four clients, legitimate writes to these two attributes ran under ten per quarter per forest. Budget two allowlist entries per quarter, each with an owner and an expiry; anything writing these attributes that is not on the list is either a new delegation being stood up (which the directory team should have announced) or an attack path being built. The rule's power is timing: it fires at path-CONSTRUCTION, one step ahead of the walk, which is the only detection plane where you beat the attacker to the next hop.

## What I would hunt next

Three surfaces this topic implies that my own engagements keep underexploring. First, edge half-life: measure how long each dangerous ACL edge persists after being reported -- I suspect remediation half-life is the real security metric of an AD program, and nobody tracks it. Second, OU-move pathways: GPO inheritance changes on object moves are ACL-adjacent privilege events with their own 5136-class telemetry, and I have never seen a client audit them. Third, the enrollment-graph problem: import certificate templates as first-class BloodHound nodes with enrollment edges, so ADCS paths get the same distance metric as ACL paths -- right now they live in a separate tooling universe and therefore in a separate remediation budget.

## Proof of concept

`v5-poc/active-directory-attack-paths-poc.py` is the walk-planner as code: a fully offline graph analyzer over a fixture adjacency list of real edge types (GenericAll, WriteDacl, ForceChangePassword, AllowedToAct, GetChangesAll), computing the shortest path to Domain Admin with Dijkstra weighted by edge cost, and flagging the cheapest cut -- the smallest set of edges whose removal collapses the most paths. On the lab fixture it exits 0 with:

```python
        path = dijkstra(graph, source, "DA-GROUP")
        print("[PATH] %s" % " -> ".join(path))
        for (a, b, etype) in path_edges(graph, path):
            print("  %-22s %s -> %s" % (etype, a, b))
```

Expected output shape: `[PATH] svc_helpdesk -> GRP_LEGACY -> DA-GROUP (cost 6)`, followed by per-edge cost lines, then `[CHEAPEST CUT] remove AllowedToAct+DA WS0142$ -> DA-GROUP : 4 of 7 paths die`. Point the same code at a SharpHound-derived edge list and the planner runs unchanged.

## The lab

`v5-lab/active-directory-attack-paths-lab.yml` stands up a Samba AD DC container (real LDAP and Kerberos on 389/636/88) plus an attacker-side container with ldap-utils, and the file's header recipe walks promotion, the four fixture ACL grants, and a SharpHound-style edge export -- under 30 minutes on any Linux host, with the poc running offline against the exported edges either way.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## The senior layer

### Where it breaks at scale
BloodHound finds the paths; what it does not find is the *stale* truth — the graph you collected on day one describes an estate that the helpdesk has been rearranging since. The senior failure is walking a path whose edge disappeared on day two. At scale, collection cadence is an operational decision: re-collect the blast-radius neighborhood of any path you are actively walking, and treat "edge confirmed dead" as intelligence, not failure.

### The advanced variant
Own the non-graph edges that make senior DA demonstrations possible: shadow credentials (msDS-KeyCredentialLink abuse that sidesteps password changes entirely), UnPAC-the-hash on smart-card accounts, and the certificate escape routes through ADCS misconfiguration — ESC1-ESC8 as a family, not a list. The advanced proof is DA through a path the blue team has never staged a detection for, then — the part almost nobody does — writing the detection rule for the exact telemetry your own path generated before you leave.

### The hand-off
Certificate-route depth is in `adcs-security-assessment`; Kerberos-protocol-level abuse is the protocol mirror in `kerberos-attack-cheatsheet`; the detections you owe the defender belong in `sigma-detection-rules` and `mitre-attack-mapping-lab`.
