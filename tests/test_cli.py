"""Black-box tests over saved-rule fixtures and malformed temporary inputs."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

BIN = Path(sys.argv[1]).resolve()
FIXTURES = Path("fixtures/docker")
checks = 0


def run(code, *args, contains=None, text=False):
    global checks
    process = subprocess.run([BIN, *map(str, args)], capture_output=True, text=True, check=False)
    assert process.returncode == code, (args, process.returncode, process.stderr, process.stdout[:1000])
    checks += 1
    if contains is not None:
        assert contains in process.stderr, (contains, process.stderr)
    return process.stdout if text or code == 2 else json.loads(process.stdout)


def file(name):
    return FIXTURES / (name + ".json")


def diff(code, after, query):
    return run(code, "diff", file("baseline"), file(after), file(query))


protected = run(0, "verify", file("baseline"), file("private-db"))
assert protected["status"] == "proven" and protected["denied_example"]["verdict"] == "drop"
exposed = run(1, "verify", file("exposed"), file("private-db"))
witness = exposed["counterexample"]
assert witness["terminal"]["node"] == "db"
assert witness["original"]["dport"] == 15432 and witness["final"]["dport"] == 5432
assert witness["final"]["dst"] == "172.19.0.2"

with tempfile.TemporaryDirectory() as folder:
    packet = Path(folder) / "packet.json"
    packet.write_text(json.dumps({"start": witness["start"], "packet": witness["original"]}))
    assert run(0, "trace", file("exposed"), packet) == witness

output = run(0, "explain", file("exposed"), file("db-packet"), text=True)
assert "translated destination" in output and "exposed.rules:" in output and "filter/FORWARD" in output
assert run(0, "trace", file("baseline"), file("db-packet"))["verdict"] == "drop"
report = diff(1, "exposed", "private-db")
assert report["property"]["regression"] and report["complete"]
assert set(report["examples"]) == {"newly_reachable", "verdict_changed", "nat_changed"}
assert report["changes"][0]["original"]["dport"] == [15432, 15432]
assert report == diff(1, "exposed", "private-db")
report = diff(1, "disconnected", "web-required")
assert report["property"]["regression"] and "newly_unreachable" in report["examples"]
assert "nat_changed" not in report["examples"]
report = diff(0, "equivalent", "wan-all")
assert report["status"] == "equivalent" and report["changes"] == []
assert report["analysis"]["classified_cells"] > 4
report = diff(1, "segmentation", "guest-isolated")
assert report["property"]["regression"] and "newly_reachable" in report["examples"]
report = diff(1, "nat-changed", "web-required")
assert list(report["examples"]) == ["nat_changed"] and not report["property"]["regression"]
assert report["examples"]["nat_changed"]["after"]["final"]["dport"] == 81
report = diff(3, "uncertain", "web-required")
assert not report["complete"] and report["status"] == "inconclusive"
unknown = run(3, "verify", file("uncertain"), file("web-required"))
assert unknown["uncertain_example"]["events"][-1]["origin"]["text"].endswith("--ctstate ESTABLISHED -j ACCEPT")
assert run(0, "verify", file("uncertain"), file("private-db"))["status"] == "proven"

loop_dir = Path("fixtures/loop")
loop = run(0, "trace", loop_dir / "network.json", loop_dir / "packet.json")
assert loop["verdict"] == "loop" and any("via transit" in entry["detail"] for entry in loop["events"])

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    model_file = root / "network.json"
    rule_file = root / "firewall.rules"
    packet_file = root / "packet.json"
    model = {"nodes": [{"id": "host", "interfaces": [{"id": "wan", "addresses": ["192.0.2.1/24"]}],
                        "iptables": "firewall.rules"}]}
    packet = {"start": {"node": "host", "interface": "wan"},
              "packet": {"src": "192.0.2.2", "dst": "192.0.2.1", "protocol": "udp", "dport": 53}}
    model_file.write_text(json.dumps(model))
    packet_file.write_text(json.dumps(packet))
    header = "*filter\n:INPUT ACCEPT [0:0]\n"
    for rules, message in [
        (header, "missing COMMIT"),
        (header + "-A MISSING -j DROP\nCOMMIT\n", "undeclared chain"),
        (header + "-A INPUT -d \nCOMMIT\n", "missing argument"),
        (header + "-A INPUT -m comment --comment \"broken\nCOMMIT\n", "unterminated quote"),
        (header + "-A INPUT -p udp --dport 99:53 -j DROP\nCOMMIT\n", "reversed port interval"),
        (header + "-A INPUT -d 192.0.2.256 -j DROP\nCOMMIT\n", "invalid IPv4 address"),
        ('{"nftables":[]}\n', "expected iptables-save"),
    ]:
        rule_file.write_text(rules)
        run(2, "trace", model_file, packet_file, contains=message)
    for rule in [
        "-A INPUT -p udp --dport 53 -j NFQUEUE",
        "-A INPUT -p udp --dport 53 -m set --match-set dns src -j DROP",
        "-A INPUT -p udp --dport 53 -j ACCEPT --unmodeled",
    ]:
        rule_file.write_text(header + rule + "\nCOMMIT\n")
        assert run(3, "trace", model_file, packet_file)["verdict"] == "unknown"
    rule_file.write_text(header + "COMMIT\n*raw\n:PREROUTING ACCEPT [0:0]\n"
                         "-A PREROUTING -p udp -j NOTRACK\nCOMMIT\n")
    assert run(3, "trace", model_file, packet_file)["events"][-1]["stage"] == "ingress"
    rule_file.write_text(header + "-A INPUT -i wan ! -s 192.0.2.1 -p udp -m udp "
                         "--dport 52:54 -j REJECT --reject-with icmp-port-unreachable\nCOMMIT\n")
    assert run(0, "trace", model_file, packet_file)["verdict"] == "reject"
    rule_file.write_text(header + "COMMIT\n")
    bad_packet = json.loads(json.dumps(packet))
    bad_packet["packet"]["dport"] = 65536
    packet_file.write_text(json.dumps(bad_packet))
    run(2, "trace", model_file, packet_file, contains="integer out of range")
    packet_file.write_text(json.dumps(packet).replace('"dport": 53', '"dport": 53, "dport": 54'))
    run(2, "trace", model_file, packet_file, contains="duplicate JSON key")
    packet_file.write_text(json.dumps(packet))
    model["nodes"][0]["routes"] = [{"prefix": "192.0.2.0/24", "out": "wan"},
                                 {"prefix": "192.0.2.99/24", "out": "wan"}]
    model_file.write_text(json.dumps(model))
    run(2, "trace", model_file, packet_file, contains="equal destination prefixes")
    model["nodes"][0]["routes"] = []
    model["nodes"][0]["interfaces"][0]["peer"] = {"node": "missing", "interface": "wan"}
    model_file.write_text(json.dumps(model))
    run(2, "trace", model_file, packet_file, contains="missing peer")

print(f"{checks} CLI invocations passed")

stateful = Path("fixtures/stateful")


def state(name):
    return stateful / (name + ".json")


previous_checks = checks
report = run(0, "verify", state("restricted"), state("client-required"))
assert report["profile"] == "tcp_syn" and report["delivered_example"]["terminal"]["node"] == "db"
run(0, "verify", state("restricted"), state("guest-isolation"))
exposure = run(1, "diff", state("restricted"), state("exposed"), state("public-isolation"))
assert exposure["property"]["regression"] and exposure["examples"]["newly_reachable"]["after"]["verdict"] == "delivered"
disconnected = run(1, "diff", state("restricted"), state("reordered"), state("client-required"))
assert disconnected["property"]["regression"] and "newly_unreachable" in disconnected["examples"]
translation = run(1, "diff", state("restricted"), state("snat-revised"), state("client-required"))
assert list(translation["examples"]) == ["nat_changed"]
assert translation["examples"]["nat_changed"]["after"]["final"]["sport"] == 40001
opaque = run(3, "verify", state("masquerade"), state("client-required"))
assert opaque["status"] == "inconclusive" and "MASQUERADE" in opaque["uncertain_example"]["events"][-1]["detail"]
exchange = run(0, "connect", state("restricted"), state("tcp"))
assert exchange["phase"] == "complete" and [p["leg"] for p in exchange["packets"]] == ["initial", "reply", "ack"]
reply = exchange["packets"][1]
assert reply["final"]["src"] == "192.0.2.1" and reply["final"]["sport"] == 15432
provenance = [(event["stage"], event["origin"]["text"]) for event in reply["events"]
              if event["detail"].startswith("reversed") and "origin" in event]
assert provenance[0][0] == "nat/PREROUTING" and "-j SNAT" in provenance[0][1]
assert provenance[1][0] == "nat/POSTROUTING" and "-j DNAT" in provenance[1][1]
regression = run(1, "connect-diff", state("restricted"), state("reply-blocked"), state("tcp"))
assert regression["regression"] and regression["after"]["phase"] == "reply"
assert regression["after"]["packets"][0]["verdict"] == "delivered"
assert regression["after"]["packets"][1]["verdict"] == "drop"
run(0, "connect", state("restricted"), state("udp"))
run(3, "connect", state("masquerade"), state("tcp"))
with tempfile.TemporaryDirectory() as folder:
    path = Path(folder) / "profile.json"
    request = {"start": {"node": "edge", "interface": "wan"},
               "packet": json.loads(state("tcp").read_text())["packet"]}
    path.write_text(json.dumps(request))
    assert run(3, "trace", state("restricted"), path)["verdict"] == "unknown"
    path.write_text(json.dumps(dict(request, profile="udp_first")))
    run(2, "trace", state("restricted"), path, contains="protocol conflicts")
    rules = Path(folder) / "transport.rules"
    rules.write_text("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p sctp --dport 80 -j DROP\nCOMMIT\n")
    local = Path(folder) / "local.json"
    local.write_text(json.dumps({"nodes": [{"id": "edge", "iptables": rules.name,
        "interfaces": [{"id": "wan", "addresses": ["192.0.2.1"]}]}]}))
    path.write_text(json.dumps({"start": request["start"], "packet": {
        "src": "192.0.2.20", "dst": "192.0.2.1", "protocol": 132}}))
    assert run(3, "trace", local, path)["verdict"] == "unknown"

print(f"{checks - previous_checks} v0.2 CLI invocations passed")
