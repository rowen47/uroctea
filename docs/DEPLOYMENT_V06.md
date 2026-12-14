# Offline deployment checks

Build the C++ engine with `make -j2`. The Python 3 collector and report tools use the standard library. The engine verifies saved files offline.

```sh
python3 tools/netproof_verify.py fixtures/v05/equivalent.json fixtures/deployment/policies.json \
  --baseline fixtures/v05/baseline.json --json build/deployment.json --html build/deployment.html
```

The candidate above satisfies four policies. Substitute `fixtures/v05/exposed.json` to trigger the database publication violation. Use fresh output filenames. The default writes JSON to stdout and policy summaries to stderr. With a baseline, the report includes added and removed bindings, changes to host addresses, and behavioral changes within the selected connection cases. `--require-no-change` also fails for a definite selected behavior or publication change. The [GitHub Actions workflow](../.github/workflows/offline.yml) provisions an ephemeral build container on a GitHub-hosted runner. Dependency provisioning and checkout are separate from verification. The demo and checks run offline on repository fixtures and do not need root privileges.

| Exit | Meaning |
| --- | --- |
| 0 | All declared policies satisfied and required checks resolved |
| 1 | Definite security or connectivity violation, or change with `--require-no-change` |
| 2 | Invalid input, output collision or tool error |
| 3 | Incomplete analysis or unresolved scope |

A definite failure takes precedence over unknowns. A case marked unknown, an unresolved comparison, or an incomplete capture prevents a CI pass. Exit 0 applies to the declared cases and capture assumptions.

## Policies

Use a JSON object with `"schema": 1` and a nonempty `policies` array. Each policy has a unique `id`. Select a `service`, a `network`, or `{"all_services": true}`. Use `on_network` to select one attachment of a named service, and `except_services` to exclude authorized clients from a broad source selector.

- Set `access: "direct"` or `"published"` with `from`, `to`, `protocol` and `target_port`. `all_connections` requires every selected exchange to complete its reply path. `some_connection` requires a complete witness. `no_connection` forbids complete exchanges. `no_new_connections` detects new complete exchanges against a baseline. Limit source ports when the assertion intentionally covers a bounded range.
- Set `access: "binding"` with `to` and `require: "no_publication"` to forbid published bindings. Use `"allowed_bindings"` with `host_ips` to restrict every observed binding to an IPv4 address allowlist, including an exact loopback address. Optional `protocol` and `target_port` narrow the inventory scope. A binding restriction by itself does not require a publication or establish reachability. IPv6 bindings are outside the IPv4 allowlist.
- To constrain exposure, combine a binding policy with a connection policy for explicitly identified outside clients. Host-origin loopback and proxy packet delivery remain outside the routed profile. [Captured Docker profile](HOST_LOCAL_V062.md)

Reports include issues, assumptions, endpoint scope, translated tuples and origin records. To reproduce a connection counterexample, copy its `request` object to `request.json` and run `build/uroct replay SNAPSHOT.json request.json --text` on the relevant snapshot. Binding violations instead reference the observed publish record directly. Open HTML locally. It embeds the structured evidence, uses escaped data and loads no external resources.

## Public demo export

Run `python3 tools/demo.py build/demo` from the source tree with a fresh output directory. This path only evaluates the pinned synthetic inputs in `fixtures/deployment/demo-inputs.sha256`. It runs from the repository root with relative snapshot and policy names, so rule, policy and capture provenance is relative from the start. The normal integrity checks still run. The demo stages both results, checks the expected policy outcomes and portable provenance, then compares the embedded HTML evidence with the complete JSON before placing the files in the output directory.

This is a reviewed synthetic export. General deployment reports keep their original provenance and can expose sensitive information. Review those reports privately before sharing. The published demo contains no workstation paths or live guest data.

## Runtime capture scope

Run `tools/netproof_collect.py` only in an explicitly authorized disposable Linux guest, from its administrator shell. The collector reads IPv4 main and additional route tables, IPv4 policy rules, IP addresses, link and bridge configuration, neighbor and FDB state, forwarding knobs, both firewall exports, and selected local Docker inspect fields. Kernel/netlink/firewall read access, Docker socket access, and namespace entry are required. There is no daemon start, container exec, traffic probe or network mutation in the collector. The guest matrix performs its own separately authorized active testing.

Select each container and network with repeated `--container` and `--network` flags. A selected bridge must include every endpoint in the capture. The collector connects to the guest's local Docker socket and checks each inspected PID's network namespace before and after capturing it. Optional `--outside NAMESPACE HOST_VETH PEER_VETH` captures an existing synthetic client namespace and requires reciprocal link indices. There is no external discovery.

`--backend iptables-save` selects an iptables-nf_tables deployment. Capture both views and review mixed rule ownership, especially additional native rules in a shared table. `--backend nftables-json` selects the native snapshot. The collector flags separate legacy activity or an inability to rule it out. `--firewall-only` attests disabled userland proxy and a firewall-backed path. `--confirm-bridge` attests bridge-level filtering has been reviewed and is absent. `--bridge-module-absent` is for a guest with br_netfilter absent and no corresponding sysctls. `--fresh-flows` is limited to fresh collision-free NAT tuples. Leave any unconfirmed assumption unset. Complete capture is distinct from model support.

The output directory is created exclusively with private permissions. The collector records command arguments, timestamps, versions, namespace IDs, hashes and missing evidence. Docker environment variables, mounts, arbitrary labels and application files are excluded. Inspect raw firewall and topology artifacts for organization-specific addresses, identifiers and rule comments before sharing. Captures are sequential and can become stale during configuration changes. No ARP learning, eBPF/tc behavior, IPv6, multiple policy routing tables, VLAN, bridge filtering, hairpin or userland proxy is established by this profile.
