# Active Directory Attack Paths

How I map and walk AD attack paths on engagements: the enumeration order that finds escalation quickly, the misconfigurations that actually hold Domain Admin behind them, and the reporting that turns paths into fixes.

## Why attack paths beat individual findings

A junior tester reports five medium findings. A senior tester chains the same five into one Domain Admin path and reports one critical with a graph. The difference is not tooling - BloodHound finds the edges for everyone - it is knowing which edges are exploitable in this environment, in this change window, with this client's risk appetite for evidence collection.

## The enumeration order that pays

Start where privilege concentrates, not where hosts are:

1. **Domain caches first**: BloodHound collection (SharpHound default methods, avoiding the noisy session loops on large estates), then read the graph before touching anything. The shortest path to DA is often visible in the first five minutes: a service account with DCSync rights, a tier-0 group nested by mistake, an unconstrained delegation box holding a domain admin session.
2. **The Kerberos surface**: accounts with SPNs (roastable), accounts without pre-auth, RC4-enabled accounts. Each is a credential-rotation primitive, and each has a distinct detection signature the client may or may not be watching.
3. **Delegation configurations**: unconstrained is rare and loud; constrained and RBCD are common and quiet. RBCD in particular hides in plain sight because the ACL that grants it looks like routine service administration.
4. **ACL edges on high-value targets**: GenericAll, WriteDacl, WriteOwner, ForceChangePassword on the paths the graph highlights. Map them to the ESC-style escalation taxonomy so the report speaks in named, fixable conditions.

## Where the real escalation lives

In mature estates, the fastest DA paths are almost never exotic. They are the boring edges nobody reviews: a helpdesk group with ForceChangePassword on tier-0 accounts, a gMSA read to the wrong group, an ADCS template with ENROLLEE_SUPPLIES_SUBJECT that a 2016 migration left behind. I have walked engagements where every individual edge looked harmless in isolation and the shortest path ran through four of them.

## Evidence discipline on paths

Chains need more careful evidence than single findings, because the client will re-trace your steps. For every edge: the enumeration command that revealed it, the permission check that confirmed it, and a minimal demonstration that stops short of actual compromise where the client's rules require it - proving you could have, not that you did. The graph export goes in the appendix with the exact collection parameters, so their team can reproduce the map after remediation.

## The reporting angle that gets paths fixed

Report the path, not the edges: "a helpdesk-tier account reaches Domain Admin through three grant edges; removing any one breaks the path." Then list the edges with individual fixes and let them choose where to cut. Clients fix paths they can see; they defer five unrelated ACL findings indefinitely. Pair each path with the detection that would have caught the traversal - kerberoasting volume, unusual S4U pairs, DCSync from a non-DC source - and the finding becomes a purple-team conversation instead of a cleanup task.
