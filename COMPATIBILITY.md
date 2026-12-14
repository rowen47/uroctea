# Experimental compatibility

v0.5 adds bounded [shared bridge and MASQUERADE profiles](docs/BRIDGE_V05.md). v0.5.1 reads actual iproute2 6.15.0 bridge FDB JSON and nftables 1.1.3 numeric conntrack and network-family values in the bounded profile. v0.4 added a saved IPv4 main-FIB and namespace importer, Docker evidence normalization, and JSON/YAML Compose inspection. See [offline integration](docs/OFFLINE_INTEGRATION.md) for capture, topology and intent limits. The compatibility table identifies the v0.5 MASQUERADE addition to the earlier packet and connection model.

Independent evidence includes frozen v0.3 iptables, v0.5.1 iptables and native nftables, and the frozen v0.6.2 Docker matrix. The Docker run passed all 19 bounded IPv4 UDP cases. [Validation scope](docs/EVIDENCE_SUMMARY.md)

| Behavior | Supported profile |
| --- | --- |
| Ordered IPv4 filter INPUT/FORWARD, exact interfaces, IPv4 prefixes and TCP/UDP port intervals | Concrete trace, symbolic verify and semantic diff |
| User chains, jump, goto, RETURN and base policies | Concrete and symbolic |
| Constant PREROUTING DNAT | Concrete and symbolic, with routing after translation |
| POSTROUTING SNAT to one IPv4 address and optional fixed transport port | Explicit fresh TCP SYN or first UDP profile, assuming no tuple collision |
| `-m conntrack --ctstate NEW,ESTABLISHED,RELATED,INVALID` | State masks over the supported NEW and ESTABLISHED states. RELATED and INVALID are nonmatching for these canonical packets. Arbitrary unspecified packets yield unknown when a conntrack rule can match. |
| `--ctdir`, `--ctorigdst`, `--ctorigdstport` | Concrete and symbolic for initial packets, and concrete for modeled reply/ACK packets. The original tuple belongs to the current routing node. |
| TCP SYN/SYN-ACK/ACK or UDP request/reply | Concrete or symbolic exchange and scoped before/after comparison. Reverse bindings and return routes are checked at each modeled node. |
| Active endpoint OUTPUT, new conntrack contexts on asymmetric paths, conntrack helpers, arbitrary invalid traffic, NOTRACK and noncanonical handshakes | Unknown |
| Plain IPv4 MASQUERADE | v0.5 supports one eligible captured egress address and port preservation in a stable collision-free profile. |
| NAT pools, random allocation, port collision behavior, unsupported address-type selectors and ipset | Unknown where reached or unsupported at import, depending on the construct |

## v0.6 deployment inputs

The collector supports explicitly selected local Docker bridge networks and stable container namespaces with IPv4 main routing and reviewable firewall hooks. Mixed or incomplete exports and missing bridge evidence prevent definitive verification. v0.6.1 supports the captured main-FIB IPv4 reverse-path and bridge-netfilter profiles, with conservative handling of other contexts. The v0.6.2 Docker guest run covers the captured source validation, bridge-netfilter and host-local UDP paths. [Collector and policy scope](docs/DEPLOYMENT_V06.md)

## Host-local IPv4 in v0.6.2

The captured IPv4 iptables profile supports explicitly bound UDP source addresses, OUTPUT DNAT, route reevaluation, eligible POSTROUTING SNAT or MASQUERADE, and reverse translation into local INPUT. The local route table, loopback device and effective route_localnet must be evidenced where applicable. Native nftables OUTPUT translation, source selection for unbound sockets, local recirculation, and application listener state remain outside this profile. [Host-local validation](docs/HOST_LOCAL_V062.md)

## Native nftables JSON

| Feature | Support |
| --- | --- |
| Saved list-ruleset, family `ip` or IPv4 traffic through `inet` | Ordered rules and table-local user chains. IPv6-only tables are excluded from the IPv4 model. |
| Filter base hooks | IPv4 ingress pipeline hooks PREROUTING, INPUT, FORWARD and POSTROUTING after conntrack priority. Later chains can veto an earlier ACCEPT. Locally emitted exchanges require trivial OUTPUT and POSTROUTING. |
| NAT hooks | PREROUTING at -100 and POSTROUTING at +100. Fixed IPv4 addresses and optional fixed TCP/UDP ports. NAT options, pools, alternative priorities and anonymous maps are outside the subset. |
| Matches and statements | IPv4 protocol and address/prefix checks, TCP/UDP numeric ports and ranges, exact interface names, L4 or network-family metadata, bounded conntrack state/direction/original destination, counters, ACCEPT/DROP/REJECT and return/jump/goto. Reject response generation is outside the model. |
| Unsupported order and constructs | Equal hook priorities or effects outside known hook placement make the node unknown. Sets, maps, dynamic mutations, logging, limits and unsupported metadata yield unknown if a corresponding rule is reached. Native and iptables inputs are mutually exclusive per node. |

Hook ordering and JSON structure follow the Netfilter reference. [Base chains and verdicts](https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains) · [Stateful NAT](https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_(NAT)) · [Debian JSON format reference](https://manpages.debian.org/trixie/libnftables1/libnftables-json.5.en.html)

Actual Docker-generated rules have changed across releases. The synthetic fixtures use the published-port pattern with `DOCKER-USER`, original-destination selectors, and a stateful accept rule. Docker documents the post-DNAT position of DOCKER-USER and the original destination selectors. Public saved rules illustrate newer DOCKER-CT jumps and legacy ADDRTYPE/MASQUERADE rules. [Docker iptables docs](https://docs.docker.com/engine/network/firewall-iptables/) · [Moby #49653](https://github.com/moby/moby/issues/49653) · [Moby #44816](https://github.com/moby/moby/issues/44816)

The bounded semantics were reviewed against the Linux conntrack state/direction and tuple matcher, TCP validation and loose pickup, and NAT binding and collision logic. Linux may associate later packets in ways outside the profiles. [xt_conntrack](https://github.com/torvalds/linux/blob/v7.0/net/netfilter/xt_conntrack.c) · [conntrack core](https://github.com/torvalds/linux/blob/v7.0/net/netfilter/nf_conntrack_core.c) · [TCP tracker](https://github.com/torvalds/linux/blob/v7.0/net/netfilter/nf_conntrack_proto_tcp.c) · [NAT core](https://github.com/torvalds/linux/blob/v7.0/net/netfilter/nf_nat_core.c) · [iptables extensions](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html)

See [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) and [independent evidence](docs/EVIDENCE_SUMMARY.md) for validation boundaries.
