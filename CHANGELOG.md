# Changelog

## v0.6.2 experimental host-local Docker checkpoint

- Preserved the independent v0.6.1 evidence for all 19 cases. v0.6.2 matches 17 of the original observations offline.
- Added bounded iptables UDP OUTPUT DNAT, rerouting, source translation and reverse NAT into INPUT. The collector now records effective loopback routing evidence.
- Reported host INPUT at a different destination separately from target-container delivery. Application listener availability remains outside the packet model.

## v0.6.1 experimental Docker compatibility checkpoint

- Preserved and replayed the original Debian Docker captures. Thirteen cases matched, including two no-route observations. Five still require unsupported host-local semantics.
- Reconciled bridge topology with captured kernel links and addresses. Added bounded reverse-path validation, IPv4 bridge hooks, Docker LOCAL matches, and guarded endpoint output.
- Added structured probe errors and guest cleanup evidence, partial-evidence publication violations, and separate owner VM profiles.

## v0.6 experimental deployment verification checkpoint

- Added read-only Linux and Docker capture with namespace evidence, hashes, allowlisted Docker fields, and conservative completeness checks.
- Added publication inventory policies and an offline CI gate with JSON, terminal and static HTML reports.
- Prepared a disconnected Docker guest matrix for two infrastructure configurations and version-aware transfer commands. Independent live Docker execution is pending.

## v0.5.1 experimental Linux capture compatibility checkpoint

- Read iproute2 bridge FDB port names and normalize nftables native numeric network-family and conntrack state matches.
- Preserve and replay all 18 original Debian cases. Three matched recorded kernel observations. The corrected guest run passed all 18 cases.
- Added versioned guest instructions, explicit build and binary diagnostics, and owner-invoked VM and evidence-transfer commands.

## v0.5 experimental bridge and NAT checkpoint

- Added evidence-backed shared bridge unicast, preserving routing and switching as separate paths.
- Added port-preserving IPv4 MASQUERADE for a single captured eligible address under a stable collision-free profile.
- Added multi-container policies and a pending guest matrix for native nftables and Linux bridges with per-case fault evidence.

## v0.4 experimental integration checkpoint

- Imported saved Linux interfaces, addresses, main-table routes and firewall snapshots, with Docker endpoint, bridge and publication corroboration.
- Added offline Compose YAML/JSON intent inspection and runtime drift reporting.
- Added named infrastructure policies, semantic snapshot comparisons and replay through the existing connection engine.
- Preserved the v0.3 source and kernel test package for independent guest verification.

## v0.3 experimental checkpoint

- Added symbolic TCP and UDP exchange policies, connection-level comparison and concrete witness replay.
- Added bounded native nftables JSON import with priority-ordered IPv4 and inet hooks.
- Indexed ordered destination-port rule chains while preserving concrete replay and interpreter budgets.
- Prepared a portable Debian VM suite with JSON reports and preflight isolation checks. Independent kernel execution remains pending.

## v0.2 experimental checkpoint

- Added explicit first TCP SYN and UDP profiles, per-node original-tuple matches and bounded conntrack state/direction.
- Added fixed POSTROUTING SNAT under a collision-free binding assumption and concrete TCP/UDP exchanges with reverse NAT.
- Added synthetic Docker-style snapshots for original-tuple filtering, exposure, stateful forwarding and a reply-only failure.
- Prepared an isolated Linux two-hop packet/counter differential harness. Namespace permissions blocked kernel execution on the development host.

## v0.1 experimental checkpoint

- Added offline IPv4 traces, interval-based symbolic verification, semantic diff and a bounded iptables-save frontend.
