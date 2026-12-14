# Independent evidence summary

The independently run source for the Docker matrix was `fe79b58d43225ae23ed86eedeec3448a264dacbd`. The renamed Uroctea release export includes input and reporting hardening, presentation, and packaging changes. Its archive metadata names both source revisions. Packet interpretation for accepted inputs is unchanged. All 19 exact captures were replayed after the changes. The independent run applies to the frozen source.

| Frozen validation | Environment and scope | Result |
| --- | --- | --- |
| v0.3 | Isolated Debian, iptables-backed IPv4 | 72 packet comparisons and 17 stateful exchange legs |
| v0.5.1 | Isolated Debian, iptables and native nftables, bridge and routed UDP | 18 cases, 36 tuple slots, 50 expected counter increments |
| v0.6.2 | Disconnected Debian 13.8, Linux 6.12.121, Docker Engine 26.1.5, iptables-nft 1.8.11 | 19 cases passed, zero unsupported, mismatches, or observation errors |

In the Docker run, 22 of 38 target tuple slots recorded delivery. Both internal-network probes reported no route. The scoped DOCKER-USER experiment blocked same-bridge delivery and increased the DROP counter once. All 471 recorded capture hashes matched, and 19 delivery faults and 11 applicable port faults were rejected by the comparator. Isolation and cleanup were recorded before and after the matrix. The independently built binary's digest was confirmed by the owner. The binary was unavailable for a local rehash.

The public export includes the synthetic demo and offline test suite. The raw guest captures, earlier reports, and owner VM automation are retained separately because they contain host-specific provenance. The guest evidence covers the stated fixture paths, versions and settings.
