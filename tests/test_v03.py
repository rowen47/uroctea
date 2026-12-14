"""Offline tests for native hook behavior and the symbolic exchange contract."""

import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile

BIN = Path(sys.argv[1]).resolve()
FIX = Path("fixtures/nftables")
checks = 0


def command(code, *arguments):
    global checks
    result = subprocess.run([BIN, *map(str, arguments)], capture_output=True, text=True)
    assert result.returncode == code, (arguments, result.returncode, result.stderr, result.stdout)
    checks += 1
    return json.loads(result.stdout) if code != 2 else result.stderr


def path(name):
    return FIX / (name + ".json")


def replay(model, witness, output):
    request = output / "request.json"
    request.write_text(json.dumps(witness["request"]))
    expected = witness["candidate"]
    code = {"unknown": 3, "delivered": 0}.get(expected["verdict"], 1)
    assert command(code, "connect", model, request) == expected


def policy(name, output, first, last, source="192.0.2.20", require="all_connections",
           protocol="tcp_syn", destination_port=15432):
    file = output / "policy.json"
    file.write_text(json.dumps({"policies": [{"id": name, "require": require, "client": "client",
        "server": "db", "profile": protocol, "original": {"src": source, "dst": "192.0.2.1",
        "sport": f"{first}:{last}", "dport": destination_port}}]}))
    return file


def installed_rule_set(output, candidate):
    model = json.loads(path("restricted").read_text())
    model["nodes"][1]["nftables"] = "rules.json"
    (output / "rules.json").write_text(json.dumps(candidate))
    filename = output / "model.json"
    filename.write_text(json.dumps(model))
    return filename


with tempfile.TemporaryDirectory() as folder:
    output = Path(folder)
    result = command(0, "policy", path("restricted"), path("policies"))
    assert all(p["status"] == "satisfied" for p in result["policies"])
    udp = result["policies"][2]["example"]
    assert [packet["leg"] for packet in udp["candidate"]["packets"]] == ["initial", "reply"]
    replay(path("restricted"), udp, output)

    result = command(1, "policy", path("reply-blocked"), path("policies"), path("restricted"))
    app = result["policies"][0]
    assert app["status"] == "violated"
    witness = app["counterexample"]
    assert witness["request"]["packet"]["sport"] == 41502
    assert witness["baseline"]["phase"] == "complete" and witness["candidate"]["phase"] == "reply"
    assert len(witness["candidate"]["packets"]) == 2
    assert any("handle 30" in event.get("origin", {}).get("section", "")
               for event in witness["candidate"]["packets"][1]["events"])
    replay(path("reply-blocked"), witness, output)

    result = command(1, "policy", path("exposed"), path("no-new"), path("restricted"))
    exposure = result["policies"][0]
    assert "new_connection" in exposure["comparison"]["changes"][0]["labels"]
    replay(path("exposed"), exposure["counterexample"], output)
    command(0, "policy", path("restricted"), path("no-new"), path("restricted"))
    assert "requires a baseline" in command(2, "policy", path("exposed"), path("no-new"))

    result = command(3, "policy", path("opaque"), path("policies"))
    witness = result["policies"][0]["unknown_example"]
    assert witness["candidate"]["phase"] == "reply"
    replay(path("opaque"), witness, output)
    result = command(3, "policy", path("ambiguous-priority"), path("policies"))
    assert result["policies"][0]["unknown_example"]["candidate"]["phase"] == "initial"

    # A filter at -90 sees the translated tuple. Moving it before the -100
    # destination rewrite must block traffic to the still-public address.
    raw = json.loads(path("restricted-rules").read_text())
    early = next(entry["chain"] for entry in raw["nftables"]
                 if entry.get("chain", {}).get("name") == "after_dnat")
    early["prio"] = -108
    model = installed_rule_set(output, raw)
    result = command(1, "policy", model, path("policies"))
    assert result["policies"][0]["counterexample"]["candidate"]["phase"] == "initial"
    early["prio"] = -90

    changed_snat = json.loads(json.dumps(raw))
    fixed_mapping = next(entry["rule"] for entry in changed_snat["nftables"]
                         if entry.get("rule", {}).get("handle") == 12)
    fixed_mapping["expr"][-1]["snat"]["port"] = 40001
    model = installed_rule_set(output, changed_snat)
    result = command(0, "policy", model, path("policies"), path("restricted"))["policies"][0]
    assert all(cell["labels"] == ["nat_changed"] for cell in result["comparison"]["changes"])
    witness = result["comparison"]["examples"]["nat_changed"]
    assert witness["candidate"]["packets"][0]["final"]["sport"] == 40001
    assert witness["baseline"]["packets"][1]["final"] == witness["candidate"]["packets"][1]["final"]
    replay(model, witness, output)

    # An IPv6-only table cannot veto an IPv4 packet. A later IPv4 INPUT
    # reject does veto the earlier inet base-chain ACCEPT.
    input_objects = [
        {"table": {"family": "ip6", "name": "v6"}},
        {"chain": {"family": "ip6", "table": "v6", "name": "drop6", "hook": "input",
                   "type": "filter", "prio": 0, "policy": "drop"}},
        {"chain": {"family": "inet", "table": "edge", "name": "input_early", "hook": "input",
                   "type": "filter", "prio": 0, "policy": "accept"}},
        {"chain": {"family": "ip", "table": "nat", "name": "input_late", "hook": "input",
                   "type": "filter", "prio": 10, "policy": "accept"}},
        {"rule": {"family": "ip", "table": "nat", "chain": "input_late", "expr": [
            {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}},
                       "right": 9001}}, {"reject": {"type": "icmp", "expr": "port-unreachable"}}]}},
    ]
    model = installed_rule_set(output, {"nftables": [*raw["nftables"], *input_objects]})
    packet_file = output / "datagram.json"
    for port, expected in ((9000, "delivered"), (9001, "reject")):
        packet_file.write_text(json.dumps({"start": {"node": "edge", "interface": "wan"},
             "packet": {"src": "192.0.2.20", "dst": "192.0.2.1", "sport": 41000,
                        "dport": port, "protocol": "udp"}}))
        assert command(0, "trace", model, packet_file)["verdict"] == expected

    # Independent arithmetic model: initial delivery requires the published
    # TCP port and source prefix. The reverse filter matches the restored
    # client port. On a successful exchange both forward legs have the fixed
    # wire tuple and the client receives the public tuple.
    rng = random.Random(430117)
    for _ in range(28):
        first = rng.randrange(41496, 41506)
        last = first + rng.randrange(0, 5)
        low = rng.randrange(41496, 41506)
        high = low + rng.randrange(0, 5)
        late = {"rule": {"family": "inet", "table": "edge", "chain": "later", "handle": 99,
                        "expr": [{"match": {"op": "==", "left": {"ct": {"key": "direction"}},
                                            "right": "reply"}},
                                 {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                                            "right": {"range": [low, high]}}},
                                 {"drop": None}]}}
        model = installed_rule_set(output, {"nftables": [*raw["nftables"], late]})
        spec = policy("generated", output, first, last)
        denied = [port for port in range(first, last + 1) if low <= port <= high]
        result = command(1 if denied else 0, "policy", model, spec, path("restricted"))["policies"][0]
        observed_lost = set()
        for cell in result["comparison"]["changes"]:
            if "lost_connection" in cell["labels"]:
                a, b = cell["original"]["sport"]
                observed_lost.update(range(a, b + 1))
        assert observed_lost == set(denied)
        if denied:
            replay(model, result["counterexample"], output)
        # Exhaustive points exercise the concrete reverse route and tuple values
        # independently of the symbolic partition's endpoint selection.
        for port in range(first, last + 1):
            request = output / "point.json"
            request.write_text(json.dumps({"client": "client", "server": "db", "packet": {
                "src": "192.0.2.20", "dst": "192.0.2.1", "sport": port, "dport": 15432,
                "protocol": "tcp"}}))
            trace = command(1 if port in denied else 0, "connect", model, request)
            assert trace["packets"][0]["final"] == {"src": "10.0.0.1", "dst": "172.19.0.2",
                    "sport": 40000, "dport": 5432, "protocol": 6}
            assert trace["phase"] == ("reply" if port in denied else "complete")
            if port not in denied:
                assert trace["packets"][1]["final"] == {"src": "192.0.2.1", "dst": "192.0.2.20",
                        "sport": 15432, "dport": port, "protocol": 6}

print(f"{checks} v0.3 CLI checks (28 generated rulesets, seed 430117)")
