# v0.5 bridge and MASQUERADE profiles

The tested offline example in `fixtures/v05` has a reverse proxy, frontend, dual-attached API, database, cache and worker. An isolated synthetic Internet endpoint connects to the host through a direct routed peer. The frontend and back-end networks each share a different Docker bridge.

## Snapshot evidence

In the existing Docker manifest set `bridge_projection: "captured-unicast"`, supply an `fdb` path to a saved `bridge -j fdb show` array, and provide an optional `neighbors` path per node to its saved `ip -4 -j neigh` array. Link records must contain IPv4 endpoint MAC and reciprocal veth index evidence. The physical host veth port must be attached to the correct captured bridge. Docker membership, endpoint identifiers, addresses and IPAM must agree. Host bridge MACs also come from captured links. The original single-endpoint profile remains supported.

The optional assertions `bridge_netfilter: "disabled"` and `bridge_filter: "none"` are necessary for a definite shared bridge result. Confirm both on the source environment before declaring them. Native bridge table evidence, enabled or unconfirmed bridge netfilter, unresolved neighbors or FDB entries, VLAN filtering, STP, ambiguous links, and special port modes prevent definitive analysis in the applicable scope. Snapshots describe stable addresses and tables during one modeled exchange. No ARP learning, expiration, flooding, or FDB learning is simulated.

The supported FDB evidence comes from an untagged or VID 0 entry on the captured bridge. The import recognizes iproute2 JSON `ifname` and the earlier fixture spelling `dev`. Permanent bridge FDB rows describe local entries. A tagged-only entry, conflicting VID 0 ports or missing neighbor evidence leaves unicast unresolved. [iproute2 FDB exporter](https://github.com/iproute2/iproute2/blob/v6.15.0/bridge/fdb.c) · [Linux bridge ingress path](https://github.com/torvalds/linux/blob/v6.12/net/bridge/br_vlan.c)

The selected route determines the link next hop. An on-link endpoint needs a matching neighbor and FDB entry. Switching between two separate bridge ports delivers directly to the destination namespace and leaves the host IPv4 firewall outside the path. Traffic to the bridge's own MAC enters the host IPv4 pipeline. Routed egress uses the translated destination, captured next hop, and bridge FDB after IP filtering and NAT. Same-bridge routed hairpin, userland-proxy publication and ambiguous asymmetric conntrack paths remain unknown. Existing topology assumptions still apply, including main-only IPv4 FIBs and complete firewall capture. The `internal` flag is inventory, while effective inter-network isolation comes from captured routes and policy. The current importer preserves native direct-routing modes it cannot establish as unsupported. [Linux bridge reference](https://docs.kernel.org/networking/bridge.html) · [Docker bridge and firewall behavior](https://docs.docker.com/engine/network/packet-filtering-firewalls/) · [Docker direct routing and publication](https://docs.docker.com/engine/network/port-publishing/)

## Source translation

A namespace can declare `masquerade: "stable-collision-free"`. Plain iptables MASQUERADE and native nftables masquerade in POSTROUTING require a fresh profiled TCP or UDP flow, a nonzero source IP and port, an UP output interface with exactly one captured primary global IPv4 address, and the explicit stability and non-contention declaration. The selected address and triggering rule appear in the trace. The source port is preserved under the assumption that no previous or competing binding affects allocation. The existing reverse source NAT and established conntrack handling apply. Dynamic address changes, flags, port ranges, competing bindings, multiple addresses and unspecified allocation return unknown. [Linux IPv4 MASQUERADE implementation](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nf_nat_masquerade.c) · [Linux NAT tuple allocation](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nf_nat_core.c)

Shared bridge and address-selection evidence are preserved in snapshot reports and traces. Use `replay` and `policy --snapshot` for these profiles. The legacy standalone model export is withheld because it cannot carry that evidence.

```sh
build/uroct policy --snapshot fixtures/v05/baseline.json fixtures/v05/policies.json
build/uroct diff --snapshot fixtures/v05/baseline.json fixtures/v05/exposed.json fixtures/v05/exposure.json
build/uroct diff --snapshot fixtures/v05/baseline.json fixtures/v05/lost.json fixtures/v05/policies.json
build/uroct diff --snapshot fixtures/v05/baseline.json fixtures/v05/equivalent.json fixtures/v05/policies.json
make benchmark-v05
```

The exposure diff detects a new database publication and modeled reachability. The lost-path diff detects frontend-to-worker loss through the router. The equivalent diff detects no behavioral change for the named policies despite the added shadowed drop rule. The [isolated Debian matrix](EVIDENCE_SUMMARY.md) covers selected paths in this profile.
