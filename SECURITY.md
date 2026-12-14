# Security and trust boundary

Uroctea analyzes saved input. The engine does not contact Docker, use live routing or firewall APIs, or make network connections. Its results depend on accurate, complete snapshots. Treat unknown judgments and incomplete captures as unresolved. A network-level result does not establish that a real application listens or is healthy.

Review provenance before sharing any output. JSON, HTML, and text can include rule bodies, filenames, internal addresses and sample packets. The deployment wrapper confines referenced assets to the snapshot directory and verifies listed capture hashes. Hashes detect accidental changes against the supplied manifest. They do not authenticate its author. Use a stable directory and run verification without privileges, with separate CPU and memory limits when inputs are untrusted.

Direct library and CLI imports still accept paths from the supplied model. Run them with access only to intended data. The engine accepts regular files up to 8 MiB, limits nesting and YAML expansion, and bounds symbolic probes and rule execution. HTML output escapes dynamic fields, carries a restrictive content security policy, and uses no external assets. These are input safeguards. Keep untrusted inputs isolated from secrets and concurrent writers.

The optional collector and private guest runners have different trust requirements from the engine. The collector reads a local Docker socket and enters namespaces. The Docker runner creates and later removes synthetic resources in a disposable, disconnected guest. Review their code and privileges before owner-authorized guest use. Keep captures private until reviewed. Do not run privileged tools against a shared or production daemon.

## Reporting a vulnerability

Use the repository's private vulnerability reporting channel once the maintainer enables it. Until it is available, use a private contact agreed with the maintainer. Include the version, a small synthetic reproducer, the observed result and the impact. Omit credentials, production addresses and unreviewed traces. Coordinate disclosure privately.
