# Uroctea

**Offline network behavior verification engine · v0.6.2-experimental**

Verify paths. Validate boundaries.

Uroctea evaluates saved Linux firewall rules, routes, and Docker topology against declared requirements. Use it to check whether a proposed snapshot opens a database port, breaks an application path, or changes which connections complete. The CLI works from files and runs without Docker, root access, or a live network. It is intended for infrastructure developers and operators reviewing bounded Linux and Docker deployments. The executable is `uroct`, and the intended public repository is `uroctea`.

## Build and try the demo

Use Linux with a C++20 compiler, GNU Make, binutils, pkg-config, Linux UAPI headers, nlohmann/json, and yaml-cpp development headers and libraries. Python 3.11+ runs the demo and test helpers. Debian package names are listed below for provisioning an approved build environment.

```text
g++ make binutils pkg-config linux-libc-dev nlohmann-json3-dev libyaml-cpp-dev python3
```

```sh
make -j2
python3 tools/demo.py build/demo
```

Use a fresh report directory. The demo checks an acceptable change and an exposed database against the same baseline. The acceptable snapshot satisfies four policies. The exposed snapshot violates the no-publication policy and reports the database binding with its capture provenance. Open `build/demo/accepted.html` and `build/demo/exposed.html` locally. The demo exports reviewed synthetic data with repository-relative provenance in both JSON and HTML. [Demo export scope](docs/DEPLOYMENT_V06.md#public-demo-export) [Troubleshooting and installation](docs/TROUBLESHOOTING.md)

## Verify a change

```sh
python3 tools/netproof_verify.py fixtures/v05/exposed.json fixtures/deployment/policies.json \
  --baseline fixtures/v05/baseline.json \
  --json build/database-check.json --html build/database-check.html
```

This command exits **1** for the deliberate violation. The JSON reports added bindings, scoped behavior changes, unknowns, and relevant policy evidence. Connection counterexamples include requests for `build/uroct replay SNAPSHOT.json REQUEST.json --text`. Run `build/uroct --help` for packet tracing, import, verification, and snapshot comparison.

The [example policy](fixtures/deployment/policies.json) uses named services and networks to require frontend-to-API traffic and its reply, forbid frontend-to-database connections, and restrict publication. Connection policies also support checking for newly reachable services. With the deployment gate, exit **0** means the declared checks passed, **1** means a violation, **2** means invalid input or a tool error, and **3** means unresolved verification. [Policy format](docs/DEPLOYMENT_V06.md) · [CI workflow](.github/workflows/offline.yml)

## What a result means

The importer produces a topology and typed firewall rules with provenance. Concrete execution records each hop, verdict, and NAT transformation. Symbolic execution splits bounded packet-header intervals when a rule or route changes their behavior. Both use the same packet semantics, and the symbolic engine replays its counterexamples concretely.

Independent guest testing compared model predictions with isolated Linux packet delivery and counters. The frozen v0.6.2 Docker matrix passed 19 IPv4 UDP cases, including loopback publication, egress MASQUERADE, and a scoped same-bridge drop. The software remains experimental. Results apply to the supplied snapshot, supported paths, and capture assumptions. They establish modeled packet delivery and conntrack behavior. Application availability and omitted runtime state require separate evidence. [Architecture](ARCHITECTURE.md) · [Compatibility](COMPATIBILITY.md) · [Limitations](KNOWN_LIMITATIONS.md) · [Independent evidence](docs/EVIDENCE_SUMMARY.md)

Run `make test` for the public offline suite and `make reference` for the independent userspace comparisons when `iptables-xml` is installed. Uroctea is MIT-licensed. [License](LICENSE) [Contributing](CONTRIBUTING.md) · [Security reporting](SECURITY.md) · [Release notes](RELEASE_NOTES.md)
