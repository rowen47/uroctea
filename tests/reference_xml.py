"""Compare fixture behavior to a separate evaluator using iptables-xml's parser."""

import ipaddress
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

FIXTURES = Path("fixtures/docker")
BIN = Path(sys.argv[1]).resolve()
VIP = "198.51.100.10"


def matches(conditions, ingress, egress, packet):
    if conditions is None:
        return True
    for module in conditions:
        assert module.tag in {"match", "tcp", "comment"}, module.tag
        for term in module:
            if term.tag == "comment":
                continue
            if term.tag in {"s", "d"}:
                address = packet["src" if term.tag == "s" else "dst"]
                if ipaddress.ip_address(address) not in ipaddress.ip_network(term.text):
                    return False
            elif term.tag == "dport":
                interval = [int(port) for port in term.text.split(":")]
                if not interval[0] <= packet["dport"] <= interval[-1]:
                    return False
            else:
                actual = {"i": ingress, "o": egress, "p": packet["protocol"]}[term.tag]
                if actual != term.text:
                    return False
    return True


def chain(tables, table, name, ingress, egress, packet):
    program = tables.get((table, name))
    if program is None:
        return "ACCEPT"
    for rule in program:
        assert rule.tag == "rule"
        if not matches(rule.find("conditions"), ingress, egress, packet):
            continue
        [action] = list(rule.find("actions"))
        if action.tag == "call":
            [callee] = list(action)
            verdict = chain(tables, table, callee.tag, ingress, egress, packet)
            if verdict != "RETURN":
                return verdict
        elif action.tag == "DNAT":
            dest, port = action.findtext("to-destination").split(":")
            packet["dst"], packet["dport"] = dest, int(port)
            return "ACCEPT"
        elif action.tag == "RETURN":
            break
        else:
            assert action.tag in {"ACCEPT", "DROP"}, action.tag
            return action.tag
    return program.get("policy", "RETURN")


def reference(tables, ingress, packet):
    chain(tables, "nat", "PREROUTING", ingress, "", packet)
    dest = packet["dst"]
    if dest == VIP:
        verdict = chain(tables, "filter", "INPUT", ingress, "", packet)
        return ("delivered" if verdict == "ACCEPT" else "drop"), "edge"
    if dest in {"172.18.0.2", "172.19.0.2"}:
        egress = "web" if dest == "172.18.0.2" else "db"
        verdict = chain(tables, "filter", "FORWARD", ingress, egress, packet)
        return ("delivered", egress) if verdict == "ACCEPT" else ("drop", "edge")
    raise AssertionError(dest)


def main():
    if not shutil.which("iptables-xml"):
        sys.exit("iptables-xml is required for the optional offline reference check")
    checks = 0
    with tempfile.TemporaryDirectory() as folder:
        request = Path(folder) / "packet.json"
        for snapshot in ("baseline", "exposed", "disconnected", "equivalent", "segmentation", "nat-changed"):
            xml = subprocess.check_output(["iptables-xml", "-c", FIXTURES / (snapshot + ".rules")])
            tables = {(table.get("name"), item.get("name")): item
                      for table in ET.fromstring(xml) for item in table}
            for ingress, destination, ports in (
                ("wan", VIP, [22, 8079, 8080, 8081, 15431, 15432, 15433]),
                ("wan", "172.18.0.2", [79, 80, 81, 82]),
                ("app", VIP, [21, 22, 23]),
                ("app", "172.19.0.2", [5431, 5432, 5433]),
                ("guest", "172.19.0.2", [5431, 5432, 5433]),
            ):
                for port in ports:
                    packet = {"src": "198.51.100.20", "dst": destination, "protocol": "tcp",
                              "sport": 49152, "dport": port}
                    request.write_text(json.dumps({"start": {"node": "edge", "interface": ingress},
                                                   "packet": packet}))
                    expected, terminal = reference(tables, ingress, packet)
                    actual = json.loads(subprocess.check_output(
                        [BIN, "trace", FIXTURES / (snapshot + ".json"), request]))
                    assert (actual["verdict"], actual["terminal"]["node"]) == (expected, terminal), actual
                    assert actual["final"] == dict(packet, protocol=6), actual
                    checks += 1
    print(f"{checks} concrete checks against a separate evaluator fed by iptables-xml")


if __name__ == "__main__":
    main()
