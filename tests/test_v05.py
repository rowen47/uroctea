"""Offline bridge and source-NAT oracle and replay tests."""

import json
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile

BIN = Path(sys.argv[1]).resolve()
ROOT = Path("fixtures/v05").resolve()
checks = 0


def run(expected, *args):
    global checks
    proc = subprocess.run([BIN, *map(str, args)], capture_output=True, text=True)
    assert proc.returncode == expected, (args, proc.returncode, proc.stderr, proc.stdout[:1200])
    checks += 1
    return json.loads(proc.stdout)


def fixture(name):
    return ROOT / (name + ".json")


baseline = fixture("baseline")
policies = fixture("policies")
inspected = run(0, "import", baseline)
assert "model" not in inspected and inspected["model_export"]
assert len(inspected["inventory"]["links"]) == 8
report = run(0, "policy", "--snapshot", baseline, policies)
assert len(report["policies"]) == 8
for candidate, status, label in (
    ("exposed", 1, "changed"), ("lost", 1, "changed"), ("equivalent", 0, "equivalent"),
):
    source = fixture("exposure") if candidate == "exposed" else policies
    diff = run(status, "diff", "--snapshot", baseline, fixture(candidate), source)
    assert diff["behavior"] == label
    if candidate == "exposed":
        assert any(cell["labels"][0] == "new_connection" for case in diff["policy"]["policies"][0]["cases"]
                   for cell in case["comparison"]["changes"])
    if candidate == "lost":
        assert any("lost_connection" in cell["labels"]
                   for policy in diff["policy"]["policies"] for case in policy["cases"]
                   for cell in case["comparison"]["changes"])

with tempfile.TemporaryDirectory(dir=BIN.parent) as temporary:
    tmp = Path(temporary)
    request = tmp / "request.json"

    def packet(client, server, source, destination, sport, dport, protocol="tcp"):
        request.write_text(json.dumps({"client": client, "server": server, "packet": {
            "src": source, "dst": destination, "sport": sport, "dport": dport, "protocol": protocol}}))
        return request

    def events(trace):
        return [event for leg in trace["packets"] for event in leg["events"]]

    points = [
        ("proxy", "frontend", "172.30.0.2", "172.30.0.3", 8080, True, True),
        ("frontend", "db", "172.30.0.3", "172.31.0.3", 5432, False, False),
        ("frontend", "worker", "172.30.0.3", "172.31.0.5", 9000, True, False),
        ("worker", "internet", "172.31.0.5", "192.0.2.20", 9000, True, False),
        ("internet", "proxy", "192.0.2.20", "192.0.2.1", 18080, True, False),
    ]
    rng = random.Random(50207)
    for client, server, source, dest, dport, allowed, switches in points:
        for sport in (1, 65535, *rng.sample(range(2000, 60000), 4)):
            for protocol in ("tcp", "udp"):
                path = packet(client, server, source, dest, sport, dport, protocol)
                out = run(0 if allowed else 1, "replay", baseline, path)
                assert (out["phase"] == "complete") == allowed
                path_events = events(out)
                crosses_forward = any(item["node"] == "host" and "filter/FORWARD" == item["stage"]
                                      for item in path_events)
                assert crosses_forward != switches
                if switches:
                    assert any("bypasses" in e["detail"] and e["origin"]["file"].endswith("fdb.json")
                               for e in path_events)
                if client == "worker":
                    assert out["packets"][0]["final"]["src"] == "192.0.2.1"
                    assert out["packets"][0]["final"]["sport"] == sport
                    assert out["packets"][1]["final"]["dst"] == source
                    assert any("reversed source binding" in e["detail"] for e in path_events)

    # A dual-attached source on the other network has an asymmetric reply
    # through a router with no original binding. The engine must refuse it.
    run(3, "replay", baseline, packet("api", "db", "172.30.0.4", "172.31.0.3", 41200, 5432))
    capture = tmp / "capture"
    shutil.copytree(ROOT, capture)

    def mutate(name, filename, transform):
        data = json.loads((ROOT / (filename + ".json")).read_text())
        transform(data)
        (capture / (name + ".json")).write_text(json.dumps(data))
        return name + ".json"

    def manifest(name, transform):
        return capture / mutate(name, "baseline", transform)

    path = packet("proxy", "frontend", "172.30.0.2", "172.30.0.3", 41200, 8080)
    blocked_hooks = manifest("hooks", lambda x:x["docker"].update(bridge_netfilter="enabled"))
    run(3, "replay", blocked_hooks, path)
    filtering = manifest("filtering", lambda x:x["docker"].update(bridge_filter="active"))
    run(3, "replay", filtering, path)
    missing_fdb = mutate("incomplete-fdb", "fdb", lambda v:v.pop(1))
    run(3, "replay", manifest("fdb-missing", lambda x:x["docker"].update(fdb=missing_fdb)), path)
    empty_neighbors = mutate("empty-neighbor", "proxy-neighbors", lambda v:v.clear())
    run(3, "replay", manifest("no-neighbor", lambda x:next(n for n in x["nodes"] if n["id"]=="proxy")
                              .update(neighbors=empty_neighbors)), path)
    path = packet("worker", "internet", "172.31.0.5", "192.0.2.20", 41200, 9000, "udp")
    run(3, "replay", manifest("collision", lambda x:x["nodes"][0].pop("masquerade")), path)
    alias = mutate("multiple-egress", "host-address", lambda v:v[0]["addr_info"].append(
        dict(v[0]["addr_info"][0], local="192.0.2.2")))
    run(3, "replay", manifest("ambiguous-address", lambda x:x["nodes"][0].update(address=alias)), path)
    (capture / "random.rules").write_text((ROOT / "baseline.rules").read_text().replace(
        "-j MASQUERADE", "-j MASQUERADE --random"))
    run(3, "replay", manifest("random-allocation", lambda x:x["nodes"][0]["firewall"].update(file="random.rules")), path)

    hairpin = (ROOT / "baseline.rules").read_text().replace(
        "-A PREROUTING -i wan", "-A PREROUTING -i br-front -d 192.0.2.1 -p tcp --dport 18080 "
        "-j DNAT --to-destination 172.30.0.2:8080\n-A PREROUTING -i wan").replace(
        "-A FORWARD -j DOCKER-USER", "-A FORWARD -i br-front -o br-front -j ACCEPT\n-A FORWARD -j DOCKER-USER")
    (capture / "hairpin.rules").write_text(hairpin)
    hairpin_model = manifest("hairpin", lambda x:x["nodes"][0]["firewall"].update(file="hairpin.rules"))
    trace = run(3, "replay", hairpin_model,
                packet("frontend", "proxy", "172.30.0.3", "192.0.2.1", 41201, 18080))
    assert any("hairpin" in event["detail"] for event in events(trace))
    path = packet("worker", "internet", "172.31.0.5", "192.0.2.20", 41200, 9000, "udp")

    # Native JSON MASQUERADE exercises the same binding, including reuse on a
    # reply. This fixture is offline input and does not invoke nft.
    native = {"nftables": [
        {"table":{"family":"ip","name":"nat"}},
        {"chain":{"family":"ip","table":"nat","name":"post","type":"nat","hook":"postrouting","prio":100,"policy":"accept"}},
        {"rule":{"family":"ip","table":"nat","chain":"post","handle":3,"expr":[
            {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"wan"}},{"masquerade":None}]}},
    ]}
    (capture / "native.json").write_text(json.dumps(native))
    out = run(0, "replay", manifest("native-mode", lambda x:x["nodes"][0].update(
        firewall={"format":"nftables-json","file":"native.json"})), path)
    assert out["packets"][0]["final"]["src"] == "192.0.2.1"
    assert out["packets"][1]["final"]["dst"] == "172.31.0.5"

print(f"{checks} v0.5 infrastructure and exchange checks (seed 50207)")
