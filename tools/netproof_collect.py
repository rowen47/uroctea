#!/usr/bin/env python3
"""Collect a bounded Linux/Docker snapshot in an explicitly authorized guest."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess


DOCKER = ("docker", "--host=unix:///var/run/docker.sock")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,80}")
CONTAINER_FIELDS = (
    ".Id", ".Name", ".State.Pid", ".State.Running", ".State.Paused", ".HostConfig.NetworkMode",
    '.Config.Labels "com.docker.compose.project"', '.Config.Labels "com.docker.compose.service"',
    ".NetworkSettings.Networks", ".NetworkSettings.Ports",
)
NETWORK_FIELDS = (".Id", ".Name", ".Driver", ".Internal", ".EnableIPv6", ".IPAM.Config",
                  ".Options", ".Containers")
BRIDGE_OPTIONS = tuple("com.docker.network.bridge." + name for name in
                       ("name", "enable_icc", "enable_ip_masquerade", "gateway_mode_ipv4",
                        "gateway_mode_ipv6", "host_binding_ipv4", "trusted_host_interfaces",
                        "inhibit_ipv4", "container_iface_prefix"))
IPV4_COMMANDS = {
    "address": ("ip", "-j", "address", "show"),
    "link": ("ip", "-j", "-d", "link", "show"),
    "route": ("ip", "-4", "-j", "route", "show", "table", "main"),
    "all-routes": ("ip", "-4", "-j", "route", "show", "table", "all"),
    "rules": ("ip", "-4", "-j", "rule", "show"),
    "neighbors": ("ip", "-4", "-j", "neigh", "show"),
}


def clock():
    return datetime.now(timezone.utc).isoformat()


def select(obj, *keys):
    return {key: obj[key] for key in keys if key in obj}


def checked_id(value):
    if not IDENTIFIER.fullmatch(value) or value == "host":
        raise argparse.ArgumentTypeError("expected a safe object name other than host")
    return value


def command(argv):
    env = dict(os.environ)
    env.pop("DOCKER_CONTEXT", None)
    env["LC_ALL"] = "C"
    return subprocess.run(argv, capture_output=True, check=True, timeout=20, env=env).stdout


class Capture:
    def __init__(self, folder, run=command, read_ns=None):
        self.folder = folder
        self.run = run
        self.read_ns = read_ns or (lambda pid: os.readlink(f"/proc/{pid}/ns/net"))
        self.info = {"schema": 1, "started": clock(), "files": {}, "issues": [], "versions": {},
                     "namespaces": {}}

    def write(self, name, value):
        data = value if isinstance(value, bytes) else (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
        with (self.folder / name).open("xb") as stream:
            stream.write(data)
        return hashlib.sha256(data).hexdigest()

    def issue(self, node, kind, message):
        self.info["issues"].append({"node": node, "category": kind, "message": message})

    def get(self, node, argv, name=None, array=False, optional=False):
        timestamp = clock()
        try:
            raw = self.run(argv)
            result = json.loads(raw) if array else raw
            if array and not isinstance(result, list):
                raise ValueError("expected a JSON array")
        except (OSError, ValueError, subprocess.SubprocessError):
            if not optional:
                self.issue(node, "missing", f"collection failed for {name or argv[0]}")
            return None
        if name:
            self.info["files"][name] = {"time": timestamp, "command": list(argv),
                                         "sha256": self.write(name, raw)}
        return result

    def inspect(self, kind, name, fields):
        template = "[" + ",".join("{{json " + ("(index " + field + ")" if " " in field else field)
                                  + "}}" for field in fields) + "]"
        raw = self.get("docker", (*DOCKER, kind, "inspect", "--format", template, name))
        if raw is None:
            return None
        result = json.loads(raw)
        if not isinstance(result, list) or len(result) != len(fields):
            raise ValueError(f"unexpected sanitized Docker {kind} inspect result")
        return result

    def namespace(self, node, prefix, backend):
        entry = {"id": node}
        values = {}
        for key, args in IPV4_COMMANDS.items():
            file = f"{node}-{key}.json"
            values[key] = self.get(node, (*prefix, *args), file, array=True)
            if key not in ("all-routes", "rules") and values[key] is not None:
                entry[key] = file
        normal_rules = [{"priority": 0, "src": "all", "table": "local"},
                        {"priority": 32766, "src": "all", "table": "main"},
                        {"priority": 32767, "src": "all", "table": "default"}]
        if values["rules"] is not None and values["all-routes"] is not None:
            if values["rules"] == normal_rules and all(
                    item.get("table", "main") in ("main", "local") for item in values["all-routes"]):
                entry["routing"] = "main-only"
            else:
                self.issue(node, "unsupported", "non-default IPv4 rules or additional route tables")
        settings = {}
        for name, sysctl in (
            ("forwarding", "ipv4/ip_forward"),
            ("bridge-iptables", "bridge/bridge-nf-call-iptables"),
            ("bridge-ip6tables", "bridge/bridge-nf-call-ip6tables"),
            ("bridge-arptables", "bridge/bridge-nf-call-arptables"),
        ):
            raw = self.get(node, (*prefix, "cat", "/proc/sys/net/" + sysctl),
                           f"{node}-{name}.txt", optional=name != "forwarding")
            settings[name] = raw.decode().strip() if raw is not None else None
        self.info["namespaces"][node] = settings
        if settings["forwarding"] in ("0", "1"):
            entry["forwarding"] = settings["forwarding"] == "1"
        devices = ["all", *(row["ifname"] for row in values["link"] or [])]
        for device in devices:
            if not IDENTIFIER.fullmatch(device):
                self.issue(node, "unsupported", "interface name outside sysctl capture profile")
                continue
            rp_filter = self.get(node, (*prefix, "cat", f"/proc/sys/net/ipv4/conf/{device}/rp_filter"),
                                 f"{node}-rp-filter-{device}.txt")
            if rp_filter is not None and rp_filter.strip() != b"0":
                self.issue(node, "unsupported", f"reverse-path filtering enabled on {device}")
            self.get(node, (*prefix, "cat", f"/proc/sys/net/ipv4/conf/{device}/route_localnet"),
                     f"{node}-route-localnet-{device}.txt", optional=True)
        ipt = self.get(node, (*prefix, "iptables-save", "-c"), f"{node}-iptables.rules")
        nft = self.get(node, (*prefix, "nft", "-j", "-n", "list", "ruleset"), f"{node}-nft.json")
        legacy = self.get(node, (*prefix, "iptables-legacy-save"), f"{node}-legacy.rules", optional=True)
        tables = json.loads(nft)["nftables"] if nft is not None else []
        active = {item["table"]["family"] for item in tables if "table" in item}
        if active & {"bridge", "arp", "netdev"}:
            self.issue(node, "unsupported", "bridge, ARP or netdev firewall tables are present")
        ipt_active = ipt is not None and any(line.startswith(b"*") for line in ipt.splitlines())
        legacy_active = legacy is not None and any(line.startswith(b"*") for line in legacy.splitlines())
        if legacy is None or legacy_active:
            self.issue(node, "unsupported", "could not exclude an active IPv4 legacy firewall")
        if backend == "nftables-json" and nft is not None:
            entry["firewall"] = {"format": backend, "file": f"{node}-nft.json"}
        elif backend == "iptables-save" and ipt is not None:
            entry["firewall"] = {"format": backend, "file": f"{node}-iptables.rules"}
            names = {line[1:].decode() for line in ipt.splitlines() if line.startswith(b"*")}
            if any((item["table"]["family"] == "inet" or
                    (item["table"]["family"] == "ip" and item["table"]["name"] not in names))
                   for item in tables if "table" in item):
                self.issue(node, "unsupported", "nftables has IPv4 hooks beyond the selected iptables export")
        elif backend == "auto" and not ipt_active and not (active & {"ip", "inet"}) and ipt is not None and nft is not None:
            entry["firewall"] = {"format": "none"}
        elif backend == "auto":
            self.issue(node, "unsupported", "active firewall needs explicit export selection")
        return entry, values["link"] or [], settings, active

    def collect(self, config):
        for cmd in (("ip", "-V"), ("bridge", "-V"), ("iptables", "-V"), ("nft", "-V"),
                    (*DOCKER, "version", "--format", "{{.Server.Version}}")):
            output = self.get("host", cmd)
            if output is not None:
                self.info["versions"][cmd[0]] = output.decode().strip()
        self.info["versions"]["kernel"] = os.uname().release
        if config.backend == "iptables-save" and "(nf_tables)" not in self.info["versions"].get("iptables", ""):
            self.issue("host", "unsupported", "iptables export requires the nf_tables frontend")
        host, host_links, settings, active = self.namespace("host", (), config.backend)
        if config.fresh_flows:
            host["masquerade"] = "stable-collision-free"
        root_ns = self.read_ns("self")
        identities = {root_ns}
        nodes = [host]
        networks, containers, mapping = [], [], {}
        for alias in config.containers:
            details = self.inspect("container", alias, CONTAINER_FIELDS)
            if details is None:
                continue
            ident, name, pid, running, paused, mode, project, service, membership, ports = details
            labels = {f"com.docker.compose.{key}": value for key, value in
                      (("project", project), ("service", service)) if value}
            containers.append({"Id": ident, "Name": name.lstrip("/"), "Config": {"Labels": labels},
                               "State": {"Running": running, "Paused": paused},
                               "HostConfig": {"NetworkMode": mode},
                               "NetworkSettings": {"Ports": None if ports is None else {
                                   key: None if binds is None else [select(row, "HostIp", "HostPort") for row in binds]
                                   for key, binds in ports.items()},
                                   "Networks": {key: select(row, "NetworkID", "EndpointID", "IPAddress",
                                                           "IPPrefixLen", "Gateway", "MacAddress")
                                                for key, row in (membership or {}).items()}}})
            if type(pid) is not int or pid <= 1 or not running or paused or mode in ("host", "none") or mode.startswith("container:"):
                self.issue(alias, "unsupported", "container has no independent running namespace")
                continue
            try:
                identity = self.read_ns(pid)
                if identity in identities:
                    raise ValueError("shared namespace")
                entry, _, _, _ = self.namespace(alias, ("nsenter", "--net", "--target", str(pid)), "nftables-json")
                after = self.inspect("container", alias, CONTAINER_FIELDS)
                if after != details or self.read_ns(pid) != identity:
                    raise ValueError("unstable namespace")
            except (OSError, ValueError):
                self.issue(alias, "unsupported", "container namespace changed or could not be verified")
                continue
            nodes.append(entry)
            identities.add(identity)
            self.info["namespaces"][alias]["identity"] = identity
            mapping[ident] = alias
        for name in config.networks:
            values = self.inspect("network", name, NETWORK_FIELDS)
            if values is None:
                continue
            ident, observed, driver, internal, ipv6, ipam, opts, members = values
            if ipv6:
                self.issue(name, "unsupported", "Docker network has IPv6 enabled")
            networks.append({"Id": ident, "Name": observed, "Driver": driver, "Internal": internal,
                             "IPAM": {"Config": [select(row, "Subnet", "Gateway") for row in ipam or []]},
                             "Options": select(opts or {}, *BRIDGE_OPTIONS),
                             "Containers": {key: select(row, "IPv4Address", "EndpointID", "MacAddress")
                                            for key, row in (members or {}).items()}})
        if any(set(net["Containers"]) - mapping.keys() for net in networks):
            self.issue("docker", "missing", "selected networks contain containers outside the verified scope")
        for asset, data in (("containers.json", containers), ("networks.json", networks)):
            self.info["files"][asset] = {"time": clock(), "sha256": self.write(asset, data),
                                          "source": "allowlisted local Docker inspect projection"}
        fdb = self.get("host", ("bridge", "-j", "fdb", "show"), "fdb.json", array=True)
        self.get("host", ("bridge", "-j", "link", "show"), "bridge-links.json", array=True)
        supported_bridge = settings["bridge-iptables"] in ("0", None) and not active & {"bridge", "arp", "netdev"}
        for row in host_links:
            info = row.get("linkinfo", {})
            if info.get("info_kind") == "bridge" and any(
                    info.get("info_data", {}).get(flag, 0) not in (0, False)
                    for flag in ("nf_call_iptables", "nf_call_ip6tables", "nf_call_arptables")):
                supported_bridge = False
        if settings["bridge-iptables"] is None and not config.bridge_module_absent:
            supported_bridge = False
        docker = {"networks": "networks.json", "containers": "containers.json", "namespaces": mapping,
                  "bridge_projection": "captured-unicast"}
        if fdb is not None:
            docker["fdb"] = "fdb.json"
        if supported_bridge and config.confirm_bridge:
            docker.update(bridge_netfilter="disabled", bridge_filter="none")
        else:
            self.issue("host", "unsupported", "bridge hook coverage is unconfirmed or active")
        if config.firewall_only:
            docker["publication_path"] = "captured-firewall"
        else:
            self.issue("host", "unsupported", "firewall-only publication path is unconfirmed")
        manifest = {"schema": 1, "host": "host", "nodes": nodes, "docker": docker, "collection": "collection.json"}
        if config.outside:
            namespace, host_port, guest_port = config.outside
            outside_links = ("ip", "netns", "exec", namespace)
            raw = self.get(namespace, (*outside_links, "readlink", "/proc/self/ns/net"))
            identity = raw.decode().strip() if raw is not None else ""
            if not re.fullmatch(r"net:\[\d+\]", identity) or identity in identities:
                self.issue(namespace, "unsupported", "external fixture namespace identity is invalid or shared")
            else:
                entry, links, _, _ = self.namespace(namespace, outside_links, "nftables-json")
                if reciprocal(host_links, host_port, links, guest_port):
                    nodes.append(entry)
                    self.info["namespaces"][namespace]["identity"] = identity
                    end = {"node": namespace, "interface": guest_port}
                    manifest["links"] = [{"left": {"node": "host", "interface": host_port}, "right": end}]
                    manifest["zones"] = {"external": [end]}
                else:
                    self.issue(namespace, "missing", "external fixture lacks reciprocal veth evidence")
        self.info["namespaces"]["host"]["identity"] = root_ns
        self.info.update(finished=clock(), status="incomplete" if self.info["issues"] else "captured")
        self.write("collection.json", self.info)
        self.write("snapshot.json", manifest)
        return self.info["status"]


def reciprocal(host, host_port, peer, peer_port):
    a = next((row for row in host if row.get("ifname") == host_port), {})
    b = next((row for row in peer if row.get("ifname") == peer_port), {})
    return bool(a and b and all(row.get("linkinfo", {}).get("info_kind") == "veth" for row in (a, b))
                and a.get("ifindex") == b.get("link_index") and b.get("ifindex") == a.get("link_index"))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorized-guest", action="store_true", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--container", dest="containers", type=checked_id, action="append", required=True)
    parser.add_argument("--network", dest="networks", type=checked_id, action="append", required=True)
    parser.add_argument("--outside", nargs=3, type=checked_id, metavar=("NAMESPACE", "HOST_VETH", "PEER_VETH"))
    parser.add_argument("--backend", choices=("iptables-save", "nftables-json"), required=True)
    parser.add_argument("--firewall-only", action="store_true")
    parser.add_argument("--confirm-bridge", action="store_true")
    parser.add_argument("--bridge-module-absent", action="store_true")
    parser.add_argument("--fresh-flows", action="store_true")
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        parser.error("run as guest administrator with local Docker and network-namespace read access")
    if len(set(args.containers)) != len(args.containers) or len(set(args.networks)) != len(args.networks):
        parser.error("duplicate container or network selection")
    if args.outside and args.outside[0] in args.containers:
        parser.error("external fixture name conflicts with a container")
    try:
        args.output.mkdir(mode=0o700)
        status = Capture(args.output).collect(args)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"Collection failed: {error}\n")
    print(f"{status} {args.output / 'snapshot.json'}")
    return 0 if status == "captured" else 3


if __name__ == "__main__":
    raise SystemExit(main())
