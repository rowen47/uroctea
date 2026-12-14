# Uroctea v0.6.2-experimental

Uroctea is the public name for the project previously developed as NetProof. The command is now `uroct`. This candidate provides offline verification of saved IPv4 deployment snapshots. It supports concrete packet traces, symbolic connectivity checks, before-and-after policies, and standalone JSON and HTML reports. Try the passing deployment and deliberate database exposure in the [offline demo](README.md#build-and-try-the-demo).

The redesigned HTML report brings policy violations and binding changes to the top, separately from the selected connection comparison. The synthetic demo exports relative provenance and preserves the complete structured evidence. The public export includes an active offline CI workflow.

The frozen v0.6.2 Docker matrix passed all 19 cases, including host-origin loopback publication, reverse NAT, two routing rejections, and a same-bridge DOCKER-USER drop. This release export retains packet semantics and hardens file input, YAML expansion, and validation of snapshot paths and recorded capture hashes. [Evidence summary](docs/EVIDENCE_SUMMARY.md)

Support remains bounded to the [documented profiles](COMPATIBILITY.md). Host application availability, arbitrary Linux network state, and omitted configuration are outside the proof. Use unresolved results as unresolved checks. Earlier validation artifacts and owner-specific VM automation stay with the private validation repository.

The owner confirmed MIT licensing. The existing copyright notice is preserved. [License](LICENSE)
