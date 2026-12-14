# Contributing

Use a small synthetic fixture to explain the observed and expected packet behavior. Include the tool version, command, verdict, and relevant rule provenance. Remove real addresses, usernames, credentials and operational labels before sharing captures. For a security issue, follow [SECURITY.md](SECURITY.md).

Run `make test` before proposing a change and `make reference` if `iptables-xml` is available. Keep new semantics bounded and document their unsupported cases. If a change affects packet interpretation, identify which independent tests need to be rerun and preserve the original result and source provenance. Model tests and a new independent kernel or Docker run serve different purposes.

The engine and demonstration consume saved input. Keep test fixtures isolated and synthetic.
