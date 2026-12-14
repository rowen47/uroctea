"""Validate subnet, publication, policy and provenance behavior over saved fixtures."""

import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

BIN = Path(sys.argv[1]).resolve()
FIX = Path("fixtures/infrastructure").resolve()
checks = 0


def command(expected, *arguments):
    global checks
    call = subprocess.run([BIN, *map(str, arguments)], capture_output=True, text=True)
    assert call.returncode == expected, (arguments, call.returncode, call.stderr, call.stdout[:600])
    checks += 1
    return json.loads(call.stdout)


def fixture(name):
    return FIX / (name + ".json")


def policy_entry(report, name):
    return next(item for item in report["policies"] if item["id"] == name)


base = fixture("baseline")
exposed = fixture("exposed")
policies = fixture("policies")
snapshot = command(0, "import", base)
assert snapshot == command(0, "inspect", "snapshot", base)
assert snapshot["networks"]["maintenance"] == ["db"]
assert set(snapshot["inventory"]["containers"]["db"]["networks"][i]["name"] for i in range(2)) == {"backend", "maintenance"}
assert snapshot["inventory"]["docker_networks"]["example-maintenance-network"]["internal"]
assert snapshot["inventory"]["unpublished"][0]["target"] == 8080
assert len(snapshot["inventory"]["links"]) == 5
assert any(route["gateway"] == "172.19.0.1" for route in snapshot["inventory"]["routes"])
assert snapshot["inventory"]["interfaces"]["db"]["eth1"]["address_source"]["pointer"] == "/1"
assert snapshot["publications"][0]["source"]["pointer"].endswith("/5432~1tcp/0")
assert command(0, "validate", base)["findings"] == []
assert command(0, "policy", "--snapshot", base, policies)["status"] == "satisfied"

new = command(1, "diff", "--snapshot", base, exposed, policies)
assert new["behavior"] == "changed" and new["behavior_complete"]
assert [entry["published"] for entry in new["publications"]["added"]] == [15432, 25432]
assert new["publications"]["changed_host_bindings"][0]["before"] == ["192.0.2.1"]
assert new["publications"]["changed_host_bindings"][0]["after"] == ["192.0.2.2"]
assert policy_entry(new["policy"], "guests-are-isolated")["status"] == "violated"
lost = command(1, "diff", "--snapshot", base, fixture("reply-broken"), policies)
app = policy_entry(lost["policy"], "apps-reach-db")
assert app["status"] == "violated" and any(
    cell["after_phase"] == "reply" and "lost_connection" in cell["labels"]
    for case in app["cases"] for cell in case["comparison"]["changes"])
for equivalent in ("equivalent", "baseline-nft"):
    assert command(0, "diff", "--snapshot", base, fixture(equivalent), policies)["behavior"] == "equivalent"
assert command(1, "diff", "--snapshot", base, exposed)["behavior"] == "unknown"
assert command(3, "diff", "--snapshot", base, fixture("equivalent"))["status"] == "unknown"

no_new = command(1, "policy", "--snapshot", exposed, fixture("no-new"), base)
cases = no_new["policies"][0]["cases"]
witness = next(case["counterexample"] for case in cases if case["status"] == "violated")
assert witness["candidate"]["phase"] == "complete"
assert witness["request"]["packet"]["dst"] == "192.0.2.2"
assert any(event.get("origin", {}).get("file", "").endswith("exposed.rules")
           for packet in witness["candidate"]["packets"] for event in packet["events"])

for kind in ("yaml", "json"):
    compose = command(3, "inspect", "compose", FIX / f"compose.{kind}")
    assert compose["findings"][0]["category"] == "missing" and compose["verification"] == "not_evaluated"
    observed = command(0, "inspect", "compose", FIX / f"compose.{kind}", base)
    assert observed["drift"] == [] and observed["networks"]["maintenance"]["internal"]
    assert observed["services"]["db"]["networks"]["maintenance"] == "172.20.0.2"
    changed = command(1, "inspect", "compose", FIX / f"compose.{kind}", exposed)
    assert len(changed["drift"]) == 3

with tempfile.TemporaryDirectory(dir=BIN.parent) as tmp:
    root = Path(tmp) / "fixture"
    shutil.copytree(FIX, root)
    request = root / "replay.json"
    request.write_text(json.dumps(witness["request"]))
    assert command(0, "replay", exposed, request) == witness["candidate"]
    assert command(1, "replay", base, request) == witness["baseline"]
    text = subprocess.run([BIN, "replay", exposed, request, "--text"], capture_output=True, text=True, check=True)
    checks += 1
    assert "Exchange complete" in text.stdout and "Reply" in text.stdout and "exposed.rules" in text.stdout
    normalized = root / "normalized.json"
    normalized.write_text(json.dumps(command(0, "import", exposed)["model"]))
    assert command(0, "connect", normalized, request)["phase"] == "complete"

    def data(name):
        return json.loads((root / name).read_text())

    def altered(filename, mutate, code, category=None):
        file = root / filename
        old = file.read_text()
        doc = json.loads(old)
        mutate(doc)
        file.write_text(json.dumps(doc))
        try:
            result = command(code, "validate", root / "baseline.json")
            if category:
                assert any(item["category"] == category for item in result["findings"]), result
            return result
        finally:
            file.write_text(old)

    altered("baseline.json", lambda d: d["nodes"][0].pop("link"), 3, "missing")
    altered("baseline.json", lambda d: d["nodes"][0].pop("route"), 3, "missing")
    altered("baseline.json", lambda d: d["nodes"][0].pop("firewall"), 3, "missing")
    altered("baseline.json", lambda d: d["nodes"][0]["firewall"].update(file="absent.rules"), 3, "missing")
    altered("baseline.json", lambda d: d["links"][0]["left"].update(interface="missing"), 3, "missing")
    altered("baseline.json", lambda d: d["links"].append({"left": d["links"][0]["left"],
                                                        "right": d["links"][1]["right"]}), 2, "conflict")
    altered("app-route.json", lambda d: d[0].update(gateway="172.18.0.99"), 2, "conflict")
    altered("app-route.json", lambda d: d[0].update(type="blackhole"), 3, "unsupported")
    altered("app-route.json", lambda d: d[0].update(dev="eth99"), 3, "missing")
    altered("host-address.json", lambda d: d[1]["addr_info"][0].update(local="192.0.2.1"), 2, "conflict")
    altered("app-address.json", lambda d: d[0].update(ifindex=90), 2, "conflict")
    altered("host-link.json", lambda d: d[0].update(flags=[]), 3, "unsupported")
    altered("docker-networks.json", lambda d: d[1]["Containers"].update(other={"IPv4Address":"172.19.0.3/24"}), 3,
            "unsupported")
    altered("docker-networks.json", lambda d: d[1].update(Driver="overlay"), 3, "unsupported")
    altered("docker-networks.json", lambda d: d[1].update(Name=d[0]["Name"]), 2, "conflict")
    altered("docker-inspect.json", lambda d: d[1]["NetworkSettings"]["Networks"]["maintenance"].update(
        IPAddress="172.20.0.3"), 2, "conflict")
    altered("docker-inspect.json", lambda d: d[1]["NetworkSettings"].pop("Ports"), 3, "missing")
    altered("docker-inspect.json", lambda d: d[1]["NetworkSettings"]["Ports"]["5432/tcp"].append(
        {"HostIp":"0.0.0.0","HostPort":"15432"}), 2, "conflict")
    altered("host-link.json", lambda d: d[6].update(link_index=255), 3, "missing")
    altered("docker-networks.json", lambda d: d[0]["IPAM"].update(Config=None), 3, "missing")
    altered("baseline.json", lambda d: d["nodes"][0].update(routing="policy-routing"), 3, "unsupported")
    altered("baseline.json", lambda d: d["docker"].pop("publication_path"), 3, "unsupported")
    altered("baseline.json", lambda d: d["nodes"][0].update(link="nonexistent.json"), 3, "missing")
    altered("baseline.json", lambda d: d["nodes"][0].update(link="."), 2, "invalid_input")
    altered("host-route.json", lambda d: d.append(dict(d[0],metric=10)), 3, "unsupported")

    rules = root / "baseline.rules"
    contents = rules.read_text()
    rules.write_text(contents.replace("-A DOCKER-USER -j RETURN", "-A DOCKER-USER -m limit --limit 1/s -j DROP\n-A DOCKER-USER -j RETURN"))
    opaque = command(3, "policy", "--snapshot", root / "baseline.json", root / "policies.json")
    assert policy_entry(opaque, "apps-reach-db")["status"] == "unknown"
    rules.write_text(contents)

    malformed = root / "invalid.json"
    malformed.write_text('{"schema":1, "schema":1}')
    assert command(2, "import", malformed)["findings"][0]["category"] == "invalid_input"
    malformed = root / "invalid.yml"
    malformed.write_text("services:\n  db: {}\n  db: {}\n")
    command(2, "inspect", "compose", malformed)
    compose = root / "custom.yml"
    compose.write_text("services:\n  db:\n    network_mode: host\n    ports: [\"15432-15434:5432\"]\n")
    result = command(3, "inspect", "compose", compose)
    assert sum(item["category"] == "unsupported" for item in result["findings"]) == 2
    compose.write_text("services:\n  db:\n    networks:\n      backend: {ipv4_address: 172.31.0.2}\nnetworks:\n  backend:\n    ipam: {config: [{subnet: 172.19.0.0/24}]}\n")
    command(2, "inspect", "compose", compose)

    # Import regular ip -j link output without optional details, matching
    # saved endpoint indices and bridge master evidence.
    for name in ("host-link.json", "app-link.json", "db-link.json"):
        records = data(name)
        for record in records:
            record.pop("linkinfo", None)
        (root / name).write_text(json.dumps(records))
    command(0, "validate", root / "baseline.json")
    # Compose aliases reconcile project-prefixed Docker network names via labels.
    networks = data("docker-networks.json")
    containers = data("docker-inspect.json")
    for network in networks:
        short_name = network["Name"]
        network["Name"] = "project_" + short_name
        network["Labels"] = {"com.docker.compose.project": "project", "com.docker.compose.network": short_name}
        for item in containers:
            membership = item["NetworkSettings"]["Networks"]
            if short_name in membership:
                membership["project_" + short_name] = membership.pop(short_name)
    (root / "docker-networks.json").write_text(json.dumps(networks))
    (root / "docker-inspect.json").write_text(json.dumps(containers))
    intent = data("compose.json")
    for item in intent["networks"].values():
        item.pop("name")
    (root / "compose.json").write_text(json.dumps(intent))
    assert not command(0, "inspect", "compose", root / "compose.json", root / "baseline.json")["drift"]

print(f"{checks} offline infrastructure CLI checks passed")
