# Offline infrastructure integration

Uroctea imports saved files from the capture owner. The CLI reads files only. The fixtures under `fixtures/infrastructure` describe a routed host, a frontend and a database, and two modeled client zones. The database joins both its backend network and a separate internal maintenance network.

## Snapshot manifest

Use schema 1. Each node represents one saved network namespace. Supply its saved `ip -j link`, `ip -j address`, and IPv4 main-table `ip -j route` arrays. Detailed link information from `ip -j -d link` is helpful, but Docker bridge attachments can also be backed by reciprocal link indices and master information in ordinary link captures. Capture forwarding settings separately. Supply the namespace's IPv4 `iptables-save` or native `nft -j list ruleset` file. Use `{"format":"none"}` only when the owner explicitly confirms no active firewall for that namespace. File paths are relative to their manifest unless absolute.

```json
{
  "schema": 1,
  "host": "host",
  "nodes": [{
    "id": "host",
    "link": "host-link.json",
    "address": "host-address.json",
    "route": "host-route.json",
    "routing": "main-only",
    "forwarding": true,
    "firewall": {"format": "iptables-save", "file": "host.rules"}
  }],
  "links": [],
  "zones": {}
}
```

Use `links` for direct routed relationships between captured namespaces. Each entry has a `left` and `right` with `node` and `interface`. This adjacency is an owner assertion. For veth links, the importer also checks reciprocal indices. Define a named zone as an array of node/interface pairs. The zone selects those captured IPv4 source or destination addresses. A zone called `internet` covers the clients listed in it.

For Docker, add a `docker` object with paths `networks` and `containers` to the saved arrays from `docker network inspect` and `docker inspect`. Supply `namespaces` as a mapping from exact container IDs to captured node IDs. Use `bridge_projection: "single-endpoint-routed"` and `publication_path: "captured-firewall"` only for this bounded setup. Those assertions mean that a single captured endpoint per bridge can communicate with its gateway along the evidenced veth attachment, with no separate L2 filtering, proxy or other unpublished datapath to model. The importer checks bridge names, IPAM, endpoint IDs, addresses, reported gateways and reciprocal veth evidence. It derives neither routes nor firewall rules from Docker metadata. [Docker bridge networking](https://docs.docker.com/engine/network/drivers/bridge/) · [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)

The manifest also asserts the captures are coherent, complete for the documented IPv4 scope, and from the same instant. A missing route in an otherwise complete table can produce a definite modeled no-route outcome. Missing capture files or unresolved route next hops prevent definitive policy evaluation. The normalized inventory remains available with findings. An import with status `ready` also includes a `model` object compatible with the existing model commands. Use the manifest-based commands when original capture provenance matters.

## Commands and policies

```sh
build/uroct import fixtures/infrastructure/baseline.json
build/uroct validate fixtures/infrastructure/baseline.json
build/uroct inspect compose fixtures/infrastructure/compose.yaml fixtures/infrastructure/baseline.json
build/uroct policy --snapshot fixtures/infrastructure/baseline.json fixtures/infrastructure/policies.json
build/uroct diff --snapshot fixtures/infrastructure/baseline.json fixtures/infrastructure/exposed.json fixtures/infrastructure/policies.json
build/uroct diff --snapshot fixtures/infrastructure/baseline.json fixtures/infrastructure/reply-broken.json fixtures/infrastructure/policies.json
build/uroct diff --snapshot fixtures/infrastructure/baseline.json fixtures/infrastructure/equivalent.json fixtures/infrastructure/policies.json
build/uroct diff --snapshot fixtures/infrastructure/baseline.json fixtures/infrastructure/baseline-nft.json fixtures/infrastructure/policies.json
```

Compose inspection accepts JSON, YAML, named bridge networks, internal declarations, static IPv4 endpoint addresses, and fixed TCP/UDP publication intent, including explicit host addresses. It can match observed network names or captured Compose labels and report differences in bindings, network membership, addresses, driver and internal status. It never uses declared ports or `internal` to infer effective forwarding. Without saved runtime, readiness is unknown. Inspection always reports verification as `not_evaluated`.

Infrastructure policy files contain `{"schema":1,"policies":[...]}`. Each entry has an `id`, `from`, `to`, `access` (`direct` or `published`), `require` (`no_connection`, `some_connection`, `all_connections` or `no_new_connections`), and optional `protocol` (default TCP). Use a `service`, a `network`, or `all_services: true` as a selector. For direct access, `on_network` can qualify a service selector, and `target_port` is required. For published access, `target_port` optionally restricts observed bindings by container port. `source_ports` is an optional inclusive string range. `except_services` excludes named services from the source set. For example:

```json
{
  "schema": 1,
  "policies": [{
    "id": "guests-cannot-establish-db",
    "from": {"network": "guest"},
    "to": {"service": "db", "on_network": "backend"},
    "access": "direct",
    "protocol": "tcp",
    "target_port": 5432,
    "require": "no_connection"
  }]
}
```

For a published-port comparison, the verifier queries the union of before/after observed bindings. A wildcard IPv4 binding is projected onto captured non-loopback host IPv4 addresses. The resulting original host destination and port are checked by the saved firewall and the existing symbolic connection engine. A removed binding does not prove the address is unreachable, and a new binding is not by itself a successful exchange. Save a witness's `request` object to a file and replay it with `uroct replay SNAPSHOT.json REQUEST.json` (add `--text` for a readable per-leg trace). Reports include original route records, firewall rule origins, publication evidence, and exchange phases.

`policy --snapshot CANDIDATE POLICIES BASELINE` compares modeled exchanges, and `diff --snapshot BEFORE AFTER POLICIES` additionally compares observed publications and host-address bindings. `no_new_connections` requires a baseline. Without a policy file, snapshot diff reports metadata changes and leaves behavior unknown. Policy equivalence covers the selected tuples only.

## CI and supported scope

| Exit | Meaning |
| --- | --- |
| 0 | Ready, satisfied, or equivalent within the selected modeled scope |
| 1 | Policy violated or a comparison or observed Compose declaration changed |
| 2 | Invalid inputs or conflicting capture evidence |
| 3 | Missing, unsupported or inconclusive evidence |

Findings identify missing, conflicting and unsupported input separately from owner assertions and policy results. Provenance uses capture paths and record positions. Firewall traces retain existing source origins. No kernel-equivalence claim is implied.

Verification remains restricted to observed, non-loopback IPv4 TCP/UDP exchanges across direct routed peers or evidenced single-endpoint Docker bridges. Shared bridge switching, multiple competing FIB routes, non-main routing, policy-dependent route lookup, unresolved neighbors, proxy publication, overlap, and unsupported drivers do not get definitive integration results. Compose project composition, variable expansion, dynamic/ranged publications, arbitrary YAML merge keys and cross-project selection are outside the subset. Runtime captures may still be used directly for supported topology after an unsupported Compose inspection.
