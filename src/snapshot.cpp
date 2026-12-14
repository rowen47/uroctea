#include "infra.hpp"

#include <algorithm>
#include <cctype>
#include <set>
#include <stdexcept>

namespace netproof::infra {
namespace {

using input::require;
using Path = std::filesystem::path;

Json source(const Path& file, const std::string& pointer = "") {
    return {{"file", file.string()}, {"pointer", pointer}};
}

std::string pointer_token(std::string_view value) {
    std::string result;
    for (const auto c : value) {
        if (c == '~') result += "~0";
        else if (c == '/') result += "~1";
        else result += c;
    }
    return result;
}

const Json& array(const Json& value) {
    require(value.is_array(), "expected a saved JSON array");
    return value;
}

bool ipv6(std::string_view address) { return address.find(':') != address.npos; }
bool loopback(IPv4 address) { return (address >> 24) == 127; }

std::string unicast_mac(const std::string& text) {
    if (text.size() != 17) return {};
    std::string result = text;
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (i % 3 == 2) {
            if (text[i] != ':') return {};
        } else {
            const auto c = static_cast<unsigned char>(text[i]);
            if (!std::isxdigit(c)) return {};
            result[i] = static_cast<char>(std::tolower(c));
        }
    }
    const auto low = result[1] <= '9' ? result[1] - '0' : result[1] - 'a' + 10;
    if (low % 2 || result == "00:00:00:00:00:00") return {};
    return result;
}

struct Link {
    unsigned index{}, remote_index{};
    std::string kind, master;
    unsigned master_index{};
    bool up{}, loopback_device{};
    std::size_t row{};
};

struct Capture {
    Path link_file, route_file, addr_file;
    std::map<std::string, Link> links;
    std::map<std::string, std::size_t> address_rows;
    std::vector<std::pair<Json, Json>> routes;
};

struct DockerNetwork {
    std::string name, driver, bridge;
    bool internal{};
    std::vector<std::pair<Prefix, std::optional<IPv4>>> ipam;
    Json containers;
    Json provenance;
};

class Reader {
public:
    explicit Reader(Path manifest) : path(std::move(manifest)), input_data(input::json(path)) {}
    Snapshot run();

private:
    Path path;
    Json input_data;
    Snapshot snapshot;
    std::map<std::string, Capture> captures;
    std::map<std::string, DockerNetwork> docker_networks;
    std::map<std::string, Location> bridge_endpoints;
    using FdbKey = std::pair<std::string, std::string>; // Bridge, MAC.
    std::map<FdbKey, std::pair<std::string, Origin>> fdb;
    std::set<FdbKey> ambiguous_fdb;
    bool shared_bridges{}, plain_bridge_hooks{}, active_bridge_hooks{};
    std::optional<Json> collection;

    Path resolve(const Json& value) const {
        auto relative = value.get<std::string>();
        require(!relative.empty(), "empty capture path");
        return (path.parent_path() / relative).lexically_normal();
    }

    std::optional<Json> capture(const Json& object, const std::string& key, const Json& provenance) {
        if (!object.contains(key)) {
            snapshot.findings.add("missing", "missing " + key + " capture", provenance);
            return std::nullopt;
        }
        const auto file = resolve(object.at(key));
        if (!std::filesystem::exists(file)) {
            snapshot.findings.add("missing", "capture file does not exist", source(file));
            return std::nullopt;
        }
        require(std::filesystem::is_regular_file(file), "capture must be a regular file: " + file.string());
        return input::json(file);
    }

    void read_node(const Json& entry, const Json& provenance);
    void connect_links(const Json& list);
    void connect(const Location& left, const Location& right, const Json& provenance);
    void read_docker(const Json& docker);
    void read_networks(const Json& networks, const Path& file);
    void read_containers(const Json& containers, const Json& mapping, const Path& file);
    void read_ports(const Json& ports, const std::string& id, const std::string& service,
                    const Path& file, const std::string& pointer);
    void read_routes();
    void validate_addresses();
    void read_collection();
    void add_membership(const std::string& network, const std::string& node, const std::string& iface);
};

Location location(const Json& value) {
    input::keys(value, {"node", "interface"});
    return {value.at("node"), value.at("interface")};
}

void Reader::read_node(const Json& entry, const Json& provenance) {
    input::keys(entry, {"id", "link", "address", "route", "forwarding", "firewall", "routing", "neighbors", "masquerade"});
    const auto id = entry.at("id").get<std::string>();
    require(!id.empty() && !captures.contains(id), "empty or duplicate namespace name: " + id);
    auto& captured = captures[id];
    auto& node = snapshot.model.nodes[id];
    if (entry.contains("forwarding")) node.forwarding = entry.at("forwarding").get<bool>();
    else snapshot.findings.add("missing", "IPv4 forwarding setting was not supplied", provenance);
    snapshot.inventory["namespaces"][id] = {{"forwarding", entry.value("forwarding", Json(nullptr))},
                                             {"source", provenance}};
    if (entry.value("routing", "") != "main-only")
        snapshot.findings.add("unsupported", "routing must be explicitly scoped to main-only", provenance);

    if (auto dump = capture(entry, "link", provenance)) {
        captured.link_file = resolve(entry.at("link"));
        std::set<unsigned> indices;
        std::size_t row = 0;
        for (const auto& item : array(*dump)) {
            const auto name = item.at("ifname").get<std::string>();
            const unsigned idx = input::number(item.at("ifindex"), 2147483647);
            require(idx && !name.empty() && !captured.links.contains(name) && indices.insert(idx).second,
                    "invalid or duplicate link in " + captured.link_file.string());
            Link link;
            link.row = row++;
            link.index = idx;
            if (item.contains("link_index")) link.remote_index = input::number(item.at("link_index"), 2147483647);
            if (item.contains("master")) {
                if (item.at("master").is_string()) link.master = item.at("master");
                else link.master_index = input::number(item.at("master"), 2147483647);
            }
            if (item.contains("linkinfo")) {
                const auto& info = item.at("linkinfo");
                link.kind = info.value("info_kind", "");
                const auto vlan = info.value("info_data", Json::object()).value("vlan_filtering", Json(0));
                const auto stp = info.value("info_data", Json::object()).value("stp_state", Json(0));
                const auto slave = info.value("info_slave_data", Json::object());
                auto special_port = [&] (const char* key) {
                    if (!slave.is_object() || !slave.contains(key)) return false;
                    return slave.at(key) != 0 && slave.at(key) != false;
                };
                if ((link.kind == "bridge" && ((vlan != 0 && vlan != false) || (stp != 0 && stp != false))) ||
                    special_port("isolated") || special_port("locked") || special_port("mab") ||
                    special_port("backup_port") || special_port("neigh_suppress") ||
                    (slave.is_object() && slave.contains("state") && slave.at("state") != "forwarding"))
                    snapshot.findings.add("unsupported", "VLAN, STP or special bridge port mode is outside bridge projection",
                                          source(captured.link_file, "/" + std::to_string(link.row)));
            }
            const auto flags = item.value("flags", Json::array());
            const auto operational = item.value("operstate", "");
            link.up = std::find(flags.begin(), flags.end(), "UP") != flags.end() &&
                (operational.empty() || operational == "UP" || operational == "UNKNOWN");
            link.loopback_device = item.value("link_type", "") == "loopback" &&
                std::find(flags.begin(), flags.end(), "LOOPBACK") != flags.end();
            captured.links.emplace(name, std::move(link));
            node.interfaces[name].mac = unicast_mac(item.value("address", ""));
        }
        for (auto& [name, link] : captured.links) {
            if (!link.master_index) continue;
            for (const auto& [master_name, master] : captured.links)
                if (master.index == link.master_index) link.master = master_name;
            if (link.master.empty()) snapshot.findings.add("missing", "link master index has no captured interface",
                                                           source(captured.link_file, "/" + std::to_string(link.row)));
        }
        for (const auto& [name, link] : captured.links)
            if (!link.master.empty() && !captured.links.contains(link.master))
                snapshot.findings.add("missing", "link master has no captured interface",
                                      source(captured.link_file, "/" + std::to_string(link.row)));
    }
    if (auto dump = capture(entry, "address", provenance)) {
        captured.addr_file = resolve(entry.at("address"));
        std::set<std::string> names;
        std::size_t row = 0;
        for (const auto& item : array(*dump)) {
            const auto origin = source(captured.addr_file, "/" + std::to_string(row++));
            const auto name = item.at("ifname").get<std::string>();
            require(names.insert(name).second, "duplicate address interface: " + name);
            captured.address_rows.emplace(name, row - 1);
            auto found = captured.links.find(name);
            if (found == captured.links.end()) {
                snapshot.findings.add("missing", "address interface absent from the link capture: " + name, origin);
                continue;
            }
            if (input::number(item.at("ifindex"), 2147483647) != found->second.index)
                snapshot.findings.add("conflict", "address and link interface indices disagree", origin);
            std::set<IPv4> addresses;
            bool single_global = false;
            for (const auto& addr : array(item.at("addr_info"))) {
                if (addr.at("family") != "inet") continue;
                const Prefix prefix{parse_ipv4(addr.at("local")), input::number(addr.at("prefixlen"), 32)};
                if (!addresses.insert(prefix.address).second)
                    snapshot.findings.add("conflict", "duplicate IPv4 address on interface", origin);
                else node.interfaces.at(name).addresses.push_back(prefix);
                single_global = addr.value("scope", "") == "global" && !addr.value("secondary", false) &&
                    (prefix.address >> 24) != 127 && (prefix.address >> 24) < 224 && prefix.address != 0;
                if (addr.contains("peer") || addr.value("tentative", false) || addr.value("dadfailed", false))
                    snapshot.findings.add("unsupported", "point-to-point or tentative IPv4 address", origin);
            }
            auto& iface = node.interfaces.at(name);
            if (entry.value("masquerade", "") == "stable-collision-free" && iface.addresses.size() == 1 &&
                single_global && found->second.up)
                iface.masquerade_source = Origin{captured.addr_file.string(), origin.at("pointer"), item.dump(), 0};
        }
        for (const auto& [name, link] : captured.links)
            if (!names.contains(name))
                snapshot.findings.add("missing", "link interface absent from address capture: " + name,
                                      source(captured.addr_file));
    }
    if (entry.contains("masquerade")) {
        if (entry.at("masquerade") == "stable-collision-free")
            snapshot.assumptions.push_back({{"node", id}, {"source", provenance},
                {"detail", "MASQUERADE addresses stay stable and no prior or competing NAT bindings exist"}});
        else snapshot.findings.add("unsupported", "unrecognized MASQUERADE evidence profile", provenance);
    }
    if (entry.contains("neighbors")) {
        if (auto dump = capture(entry, "neighbors", provenance)) {
            const auto file = resolve(entry.at("neighbors"));
            std::size_t row = 0;
            for (const auto& item : array(*dump)) {
                const auto pointer = "/" + std::to_string(row++);
                const auto dst = item.value("dst", "");
                const auto dev = item.value("dev", "");
                if (dst.empty() || ipv6(dst) || !node.interfaces.contains(dev)) continue;
                const auto mac = unicast_mac(item.value("lladdr", ""));
                const auto states = item.value("state", Json::array());
                const auto flags = item.value("flags", Json::array());
                if (mac.empty() || !states.is_array() || states.size() != 1 ||
                    (states[0] != "PERMANENT" && states[0] != "REACHABLE" && states[0] != "STALE" &&
                     states[0] != "DELAY" && states[0] != "PROBE") ||
                    item.value("proxy", false) || !flags.empty()) continue;
                auto& neighbors = node.interfaces.at(dev).neighbors;
                if (!neighbors.emplace(parse_ipv4(dst), Neighbor{mac, {file.string(), pointer, item.dump(), 0}}).second)
                    snapshot.findings.add("conflict", "ambiguous saved neighbor entry", source(file, pointer));
            }
        }
    }
    if (auto dump = capture(entry, "route", provenance)) {
        captured.route_file = resolve(entry.at("route"));
        std::size_t row = 0;
        for (const auto& item : array(*dump))
            captured.routes.emplace_back(item, source(captured.route_file, "/" + std::to_string(row++)));
    }
    if (!entry.contains("firewall")) {
        snapshot.findings.add("missing", "firewall capture or explicit none declaration required", provenance);
    } else {
        const auto& firewall = entry.at("firewall");
        input::keys(firewall, {"format", "file"});
        const std::string format = firewall.at("format");
        if (format == "none") {
            require(!firewall.contains("file"), "none firewall declaration cannot reference a capture");
            snapshot.assumptions.push_back({{"node", id}, {"detail", "owner declares no active firewall"},
                                            {"source", provenance}});
        } else {
            require(format == "iptables-save" || format == "nftables-json", "unknown firewall capture format");
            if (!firewall.contains("file")) {
                snapshot.findings.add("missing", "firewall capture lacks a file", provenance);
                return;
            }
            const auto file = resolve(firewall.at("file"));
            if (!std::filesystem::exists(file)) {
                snapshot.findings.add("missing", "firewall capture file does not exist", source(file));
                return;
            }
            require(std::filesystem::is_regular_file(file), "firewall capture must be a regular file");
            if (format == "iptables-save") import_iptables(node, file);
            else import_nftables(node, file);
            snapshot.inventory["firewalls"][id] = {{"format", format}, {"source", source(file)}};
            if (node.unsupported_table)
                snapshot.findings.add("unsupported", "active firewall table or hook is outside the model",
                                      source(file, node.unsupported_table->section));
        }
    }
}

void Reader::connect(const Location& left, const Location& right, const Json& provenance) {
    auto iface = [&](const Location& at) -> Interface* {
        auto node = snapshot.model.nodes.find(at.node);
        if (node == snapshot.model.nodes.end() || !node->second.interfaces.contains(at.interface)) return nullptr;
        return &node->second.interfaces.at(at.interface);
    };
    auto* a = iface(left);
    auto* b = iface(right);
    if (!a || !b) {
        snapshot.findings.add("missing", "relationship references an uncaptured interface", provenance);
        return;
    }
    if (left == right || (a->peer && a->peer != right) || (b->peer && b->peer != left)) {
        snapshot.findings.add("conflict", "relationship conflicts with an existing interface peer", provenance);
        return;
    }
    if (a->peer) return;
    const auto& l = captures.at(left.node).links.at(left.interface);
    const auto& r = captures.at(right.node).links.at(right.interface);
    if (!l.up || !r.up) snapshot.findings.add("unsupported", "relationship includes an interface without UP evidence",
                                             provenance);
    a->peer = right;
    b->peer = left;
    snapshot.inventory["links"].push_back({{"left", {{"node", left.node}, {"interface", left.interface}}},
        {"right", {{"node", right.node}, {"interface", right.interface}}}, {"source", provenance}});
}

void Reader::connect_links(const Json& list) {
    std::size_t index = 0;
    for (const auto& item : array(list)) {
        const auto origin = source(path, "/links/" + std::to_string(index++));
        input::keys(item, {"left", "right"});
        const auto left = location(item.at("left")), right = location(item.at("right"));
        if (captures.contains(left.node) && captures.contains(right.node) &&
            captures.at(left.node).links.contains(left.interface) &&
            captures.at(right.node).links.contains(right.interface)) {
            const auto& a = captures.at(left.node).links.at(left.interface);
            const auto& b = captures.at(right.node).links.at(right.interface);
            if (!a.master.empty() || !b.master.empty() || (!a.kind.empty() && a.kind != "veth") ||
                (!b.kind.empty() && b.kind != "veth")) {
                snapshot.findings.add("unsupported", "explicit links must describe direct routed peers", origin);
                continue;
            }
            if ((a.kind == "veth" || b.kind == "veth" || a.remote_index || b.remote_index) &&
                (!a.remote_index || !b.remote_index || a.remote_index != b.index || b.remote_index != a.index)) {
                snapshot.findings.add("conflict", "declared veth peer contradicts or lacks reciprocal link indices", origin);
                continue;
            }
        }
        connect(left, right, origin);
        snapshot.assumptions.push_back({{"detail", "direct routed adjacency supplied by capture owner"},
                                        {"source", origin}});
    }
}

void Reader::add_membership(const std::string& network, const std::string& node, const std::string& iface) {
    snapshot.networks[network].insert(node);
    auto& addresses = snapshot.network_addresses[{network, node}];
    for (const auto& prefix : snapshot.model.nodes.at(node).interfaces.at(iface).addresses)
        if (!loopback(prefix.address)) addresses.insert(prefix.address);
}

void Reader::read_networks(const Json& networks, const Path& file) {
    std::size_t row = 0;
    std::set<std::string> names;
    for (const auto& entry : array(networks)) {
        const auto origin = source(file, "/" + std::to_string(row++));
        const std::string id = entry.at("Id"), name = entry.at("Name");
        require(!id.empty() && !name.empty() && docker_networks.try_emplace(id).second,
                "empty or duplicate Docker network identity");
        if (!names.insert(name).second)
            snapshot.findings.add("conflict", "Docker network names are ambiguous", origin);
        auto& net = docker_networks.at(id);
        net.name = name;
        net.driver = entry.at("Driver");
        net.internal = entry.at("Internal").get<bool>();
        net.containers = entry.at("Containers");
        if (net.containers.is_null()) net.containers = Json::object();
        require(net.containers.is_object(), "invalid Docker Containers object");
        net.provenance = origin;
        auto configs = entry.at("IPAM").value("Config", Json::array());
        if (configs.is_null()) configs = Json::array();
        const auto options = entry.value("Options", Json::object());
        if (options.is_object() && options.value("com.docker.network.bridge.gateway_mode_ipv4", "nat") != "nat")
            snapshot.findings.add("unsupported", "non-NAT Docker IPv4 gateway mode", origin);
        for (const auto& config : array(configs)) {
            const std::string subnet = config.value("Subnet", "");
            if (subnet.empty() || ipv6(subnet)) continue;
            const auto range = parse_prefix(subnet);
            std::optional<IPv4> gateway;
            const std::string text = config.value("Gateway", "");
            if (!text.empty()) {
                gateway = parse_ipv4(text);
                if (!range.range().contains(*gateway))
                    snapshot.findings.add("conflict", "Docker IPAM gateway falls outside its subnet", origin);
            }
            net.ipam.emplace_back(range, gateway);
        }
        if (options.is_object()) net.bridge = options.value("com.docker.network.bridge.name", "");
        const auto labels = entry.value("Labels", Json::object());
        auto& inventory = snapshot.inventory["docker_networks"][id];
        inventory = {{"name", name}, {"driver", net.driver}, {"internal", net.internal},
                    {"bridge", net.bridge}, {"ipam", configs},
                     {"source", origin}};
        if (labels.is_object()) {
            inventory["compose_network"] = labels.value("com.docker.compose.network", "");
            inventory["compose_project"] = labels.value("com.docker.compose.project", "");
        }
        if (net.containers.empty()) continue;
        if (net.driver != "bridge") {
            snapshot.findings.add("unsupported", "active Docker network driver is not bridge", origin);
            continue;
        }
        if (!shared_bridges && net.containers.size() != 1)
            snapshot.findings.add("unsupported", "shared bridge switching is outside the routed model", origin);
        if (net.ipam.size() != 1) {
            snapshot.findings.add("missing", "bridge requires one captured IPv4 IPAM subnet", origin);
            continue;
        }
        const auto& host_links = captures.at(snapshot.host).links;
        const auto& interfaces = snapshot.model.nodes.at(snapshot.host).interfaces;
        const auto& [subnet, configured] = net.ipam.front();
        std::vector<std::pair<std::string, IPv4>> matching;
        for (const auto& [iface, link] : host_links) {
            const bool master_evidence = std::any_of(host_links.begin(), host_links.end(),
                [&](const auto& item) { return item.second.master == iface; });
            if ((link.kind != "bridge" && (!link.kind.empty() || !master_evidence)) ||
                (!net.bridge.empty() && iface != net.bridge)) continue;
            for (const auto& address : interfaces.at(iface).addresses)
                if (subnet.range().contains(address.address) && address.length == subnet.length &&
                    (!configured || address.address == *configured))
                    matching.emplace_back(iface, address.address);
        }
        if (matching.size() != 1) {
            const bool has_bridge_evidence = host_links.contains(net.bridge) &&
                captures.at(snapshot.host).address_rows.contains(net.bridge);
            snapshot.findings.add(has_bridge_evidence ? "conflict" : "missing",
                                  "Docker bridge name and gateway lack unique host bridge evidence", origin);
            net.bridge.clear();
        } else {
            net.bridge = matching.front().first;
            inventory["bridge"] = net.bridge;
            inventory["bridge_address"] = format_ipv4(matching.front().second);
            inventory["bridge_address_source"] = source(captures.at(snapshot.host).addr_file,
                "/" + std::to_string(captures.at(snapshot.host).address_rows.at(net.bridge)));
            const auto attachments = std::count_if(host_links.begin(), host_links.end(), [&](const auto& item) {
                return item.second.master == net.bridge;
            });
            const auto expected = shared_bridges ? net.containers.size() : 1;
            if (static_cast<std::size_t>(attachments) != expected)
                snapshot.findings.add("unsupported", "observed bridge ports and endpoint count disagree", origin);
            if (shared_bridges) {
                auto& iface = snapshot.model.nodes.at(snapshot.host).interfaces.at(net.bridge);
                if (iface.bridge || iface.peer)
                    snapshot.findings.add("conflict", "Docker bridge is assigned more than once", origin);
                else iface.bridge = Bridge{{}, {file.string(), origin.at("pointer"), entry.dump(), 0},
                    (plain_bridge_hooks || active_bridge_hooks) && !iface.mac.empty() &&
                    host_links.at(net.bridge).up, active_bridge_hooks};
            }
        }
    }
}

void Reader::read_ports(const Json& ports, const std::string& id, const std::string& service,
                        const Path& file, const std::string& pointer) {
    if (ports.is_null()) return;
    require(ports.is_object(), "invalid Docker port map");
    for (const auto& [key, bindings] : ports.items()) {
        const auto slash = key.find('/');
        require(slash != std::string::npos, "invalid Docker target port key");
        const auto protocol = key.substr(slash + 1);
        const auto target = input::number(std::string_view(key).substr(0, slash), 65535);
        require(target != 0, "zero Docker target port");
        if (bindings.is_null()) {
            snapshot.inventory["unpublished"].push_back({{"node", id}, {"service", service}, {"target", target},
                                                           {"protocol", protocol}, {"source", source(file, pointer + "/" + pointer_token(key))}});
            continue;
        }
        std::size_t index = 0;
        for (const auto& bind : array(bindings)) {
            const auto provenance = source(file, pointer + "/" + pointer_token(key) + "/" + std::to_string(index++));
            const auto ip = bind.at("HostIp").get<std::string>();
            const auto published = input::number(std::string_view(bind.at("HostPort").get_ref<const std::string&>()), 65535);
            require(published != 0, "zero observed published port");
            if (!ip.empty() && !ipv6(ip)) parse_ipv4(ip);
            snapshot.publications.push_back({id, service, ip, protocol, published, target, provenance});
        }
    }
}

void Reader::read_containers(const Json& containers, const Json& mapping, const Path& file) {
    require(mapping.is_object(), "Docker namespace mapping must be an object");
    std::set<std::string> ids, mapped;
    std::set<std::pair<std::string, std::string>> verified_endpoints;
    std::map<std::string, std::string> service_projects;
    std::size_t row = 0;
    for (const auto& container : array(containers)) {
        const auto pointer = "/" + std::to_string(row++);
        const auto origin = source(file, pointer);
        const std::string id = container.at("Id");
        require(!id.empty() && ids.insert(id).second, "missing or duplicate Docker container ID");
        if (!mapping.contains(id)) {
            snapshot.findings.add("missing", "Docker container has no namespace mapping", origin);
            continue;
        }
        const auto node = mapping.at(id).get<std::string>();
        if (node == snapshot.host || !captures.contains(node) || !mapped.insert(node).second) {
            snapshot.findings.add("conflict", "Docker container namespace mapping is invalid or ambiguous", origin);
            continue;
        }
        const auto& config = container.at("Config");
        const auto labels = config.value("Labels", Json::object());
        const std::string service = labels.is_object() ?
            labels.value("com.docker.compose.service", container.value("Name", "")) : container.value("Name", "");
        const auto project = labels.is_object() ? labels.value("com.docker.compose.project", "") : "";
        require(!service.empty(), "Docker container has no service label or name");
        const auto [observed_project, inserted] = service_projects.emplace(service, project);
        if (!inserted && observed_project->second != project)
            snapshot.findings.add("conflict", "same service label occurs in multiple Compose projects", origin);
        snapshot.services[service].insert(node);
        if (!container.contains("State") || !container.at("State").value("Running", false) ||
            container.at("State").value("Paused", false))
            snapshot.findings.add("unsupported", "container is not confirmed running and unpaused", origin);
        const auto mode = container.value("HostConfig", Json::object()).value("NetworkMode", "");
        if (mode == "host" || mode == "none" || mode.starts_with("container:"))
            snapshot.findings.add("unsupported", "container network mode cannot be projected independently", origin);
        const auto& settings = container.at("NetworkSettings");
        const auto& memberships = settings.at("Networks");
        require(memberships.is_object(), "invalid Docker Networks object");
        if (memberships.empty()) snapshot.findings.add("missing", "container has no captured network endpoint", origin);
        auto& observed = snapshot.inventory["containers"][node];
        observed = {{"container_id", id}, {"service", service}, {"compose_project", project},
                    {"source", origin}, {"networks", Json::array()}};
        for (const auto& [name, endpoint] : memberships.items()) {
            const auto ep_source = source(file, pointer + "/NetworkSettings/Networks/" + pointer_token(name));
            const auto net_id = endpoint.at("NetworkID").get<std::string>();
            if (!docker_networks.contains(net_id)) {
                snapshot.findings.add("missing", "Docker endpoint references uncaptured network: " + name, ep_source);
                continue;
            }
            auto& net = docker_networks.at(net_id);
            observed["networks"].push_back({{"name", name}, {"id", net_id}, {"source", ep_source}});
            if (name != net.name || !net.containers.contains(id)) {
                snapshot.findings.add("conflict", "Docker network and container endpoint views disagree", ep_source);
                continue;
            }
            verified_endpoints.emplace(net_id, id);
            const std::string ip = endpoint.value("IPAddress", "");
            if (ip.empty()) {
                snapshot.findings.add("missing", "Docker endpoint lacks IPv4 address", ep_source);
                continue;
            }
            const Prefix prefix{parse_ipv4(ip), input::number(endpoint.at("IPPrefixLen"), 32)};
            const auto& other = net.containers.at(id);
            const std::string other_address = other.value("IPv4Address", "");
            const auto endpoint_id = endpoint.value("EndpointID", "");
            if (other_address.empty() || endpoint_id.empty()) {
                snapshot.findings.add("missing", "Docker endpoint address or identifier evidence is missing", ep_source);
                continue;
            }
            const auto other_prefix = parse_prefix(other_address);
            if (prefix.address != other_prefix.address || prefix.length != other_prefix.length ||
                endpoint_id != other.value("EndpointID", "")) {
                snapshot.findings.add("conflict", "Docker endpoint identities or IPv4 addresses disagree", ep_source);
                continue;
            }
            if (net.ipam.size() == 1 && (!net.ipam.front().first.range().contains(prefix.address) ||
                prefix.length != net.ipam.front().first.length))
                snapshot.findings.add("conflict", "Docker endpoint outside captured IPAM subnet", ep_source);
            const auto gateway = endpoint.value("Gateway", "");
            if (!gateway.empty() && !net.bridge.empty()) {
                const auto address = parse_ipv4(gateway);
                const auto& bridge = snapshot.model.nodes.at(snapshot.host).interfaces.at(net.bridge);
                if (std::none_of(bridge.addresses.begin(), bridge.addresses.end(),
                    [&](const Prefix& owned) { return owned.address == address &&
                        owned.length == prefix.length && prefix.range().contains(address); }))
                    snapshot.findings.add("conflict", "Docker endpoint gateway contradicts captured bridge address", ep_source);
            }
            std::vector<std::string> interfaces;
            for (const auto& [name, iface] : snapshot.model.nodes.at(node).interfaces)
                for (const auto& address : iface.addresses)
                    if (address.address == prefix.address && address.length == prefix.length) interfaces.push_back(name);
            if (interfaces.size() != 1) {
                snapshot.findings.add("missing", "Docker endpoint lacks a unique namespace IPv4 interface", ep_source);
                continue;
            }
            add_membership(net.name, node, interfaces.front());
            const auto& local = captures.at(node).links.at(interfaces.front());
            if (net.bridge.empty() || (!shared_bridges && net.containers.size() != 1)) continue;
            std::vector<std::string> peers;
            for (const auto& [iface, link] : captures.at(snapshot.host).links)
                if ((link.kind == "veth" || link.kind.empty()) && (local.kind == "veth" || local.kind.empty()) &&
                    local.remote_index == link.index &&
                    link.remote_index == local.index && link.master == net.bridge && link.up)
                    peers.push_back(iface);
            if (peers.size() != 1) {
                snapshot.findings.add("missing", "Docker bridge endpoint lacks reciprocal host veth evidence", ep_source);
                continue;
            }
            if (!shared_bridges && !bridge_endpoints.emplace(net.bridge, Location{node, interfaces.front()}).second) {
                snapshot.findings.add("unsupported", "multiple endpoints use the same host bridge", ep_source);
                continue;
            }
            const auto evidence = Json{{"projection", shared_bridges ? "captured bridge unicast" :
                "captured single-endpoint routed bridge"},
                {"container", ep_source}, {"network", net.provenance},
                {"host_veth", source(captures.at(snapshot.host).link_file,
                 "/" + std::to_string(captures.at(snapshot.host).links.at(peers.front()).row))},
                {"endpoint_link", source(captures.at(node).link_file, "/" + std::to_string(local.row))}};
            if (!shared_bridges) {
                connect({snapshot.host, net.bridge}, {node, interfaces.front()}, evidence);
                continue;
            }
            auto& iface = snapshot.model.nodes.at(node).interfaces.at(interfaces.front());
            auto& owner = snapshot.model.nodes.at(snapshot.host).interfaces.at(net.bridge);
            const auto network_mac = other.value("MacAddress", "");
            if (iface.peer || iface.attachment || iface.mac.empty() || !local.up || !owner.bridge ||
                (!network_mac.empty() && unicast_mac(network_mac) != iface.mac) ||
                (endpoint.contains("MacAddress") && !endpoint.at("MacAddress").get<std::string>().empty() &&
                 unicast_mac(endpoint.at("MacAddress")) != iface.mac)) {
                snapshot.findings.add("unsupported", "bridge attachment lacks unique UP/MAC evidence", ep_source);
                continue;
            }
            iface.attachment = Location{snapshot.host, net.bridge};
            std::optional<Origin> proof;
            const FdbKey key{net.bridge, iface.mac};
            auto learned = fdb.find(key);
            const auto& host_links = captures.at(snapshot.host).links;
            const auto& host_interfaces = snapshot.model.nodes.at(snapshot.host).interfaces;
            const bool duplicate_mac = iface.mac == owner.mac || std::any_of(host_links.begin(), host_links.end(),
                [&](const auto& entry) {
                    return entry.second.master == net.bridge && host_interfaces.at(entry.first).mac == iface.mac;
                }) ||
                std::any_of(owner.bridge->stations.begin(), owner.bridge->stations.end(), [&](const auto& item) {
                    return item.second.mac == iface.mac && item.second.endpoint != Location{node, interfaces.front()};
                });
            if (duplicate_mac)
                snapshot.findings.add("conflict", "endpoint MAC has conflicting ownership on bridge", ep_source);
            if (!duplicate_mac && learned != fdb.end() && learned->second.first == peers.front() &&
                !ambiguous_fdb.contains(key))
                proof = learned->second.second;
            for (const auto& address : iface.addresses) {
                if (!owner.bridge->stations.emplace(address.address,
                    BridgeStation{{node, interfaces.front()}, iface.mac, peers.front(), proof}).second)
                    snapshot.findings.add("conflict", "duplicate bridge station address", ep_source);
            }
            snapshot.inventory["links"].push_back({{"left", {{"node", snapshot.host}, {"interface", net.bridge}}},
                {"right", {{"node", node}, {"interface", interfaces.front()}}}, {"mac", iface.mac},
                {"bridge_port", peers.front()}, {"source", evidence}, {"fdb", proof ?
                    source(proof->file, proof->section) : Json(nullptr)}});
        }
        if (!settings.contains("Ports")) snapshot.findings.add("missing", "Docker publication map not captured", origin);
        else read_ports(settings.at("Ports"), node, service, file, pointer + "/NetworkSettings/Ports");
    }
    for (const auto& [id, node] : mapping.items())
        if (!ids.contains(id)) snapshot.findings.add("missing", "mapped container has no Docker inspect record", source(file));
    for (const auto& [id, network] : docker_networks)
        for (const auto& [endpoint, entry] : network.containers.items())
            if (!verified_endpoints.contains({id, endpoint}))
                snapshot.findings.add("missing", "network contains an endpoint without matching container evidence",
                                      network.provenance);
}

void Reader::read_docker(const Json& docker) {
    input::keys(docker, {"networks", "containers", "namespaces", "bridge_projection", "publication_path",
                         "bridge_netfilter", "bridge_filter", "fdb"});
    const auto origin = source(path, "/docker");
    require(captures.contains(snapshot.host), "Docker snapshot requires a captured host namespace");
    const auto projection = docker.value("bridge_projection", "");
    shared_bridges = projection == "captured-unicast";
    plain_bridge_hooks = docker.value("bridge_netfilter", "") == "disabled" &&
        docker.value("bridge_filter", "") == "none";
    if (active_bridge_hooks && (!shared_bridges ||
        docker.value("publication_path", "") != "captured-firewall")) {
        snapshot.findings.add("unsupported", "active bridge hooks require a captured firewall-only bridge projection", origin);
        active_bridge_hooks = false;
    }
    if (projection != "single-endpoint-routed" && !shared_bridges)
        snapshot.findings.add("unsupported", "Docker verification requires an explicit bridge projection", origin);
    if (docker.value("publication_path", "") != "captured-firewall")
        snapshot.findings.add("unsupported", "Docker publication datapath is unspecified", origin);
    if ((projection == "single-endpoint-routed" || (shared_bridges && (plain_bridge_hooks || active_bridge_hooks))) &&
        docker.value("publication_path", "") == "captured-firewall")
        snapshot.assumptions.push_back({{"detail", shared_bridges ?
            (active_bridge_hooks ? "captured IPv4 bridge-netfilter with stable unicast and firewall-only publication" :
             "owner declares firewall-only publication and stable unicast with bridge netfilter disabled and no bridge filters") :
            "routed bridge projection and firewall-only publication path supplied by owner"}, {"source", origin}});
    if (shared_bridges && docker.contains("fdb")) {
        if (auto dump = capture(docker, "fdb", origin)) {
            const auto file = resolve(docker.at("fdb"));
            const auto& links = captures.at(snapshot.host).links;
            const auto& host_interfaces = snapshot.model.nodes.at(snapshot.host).interfaces;
            std::size_t row = 0;
            for (const auto& item : array(*dump)) {
                const auto pointer = "/" + std::to_string(row++);
                const auto mac = unicast_mac(item.value("mac", ""));
                const auto dev = item.value("dev", "");
                const auto port = item.value("ifname", dev);
                const auto flags = item.value("flags", Json::array());
                const auto state = item.value("state", "");
                // The non-VLAN-filtered bridge uses VID 0 for modeled traffic.
                if (mac.empty() || item.value("vlan", Json(0)) != 0 ||
                    (flags.is_array() && std::find(flags.begin(), flags.end(), "self") != flags.end())) continue;
                const auto link = links.find(port);
                const auto inferred_bridge = link == links.end() ? std::string{} : link->second.master;
                const auto bridge = item.value("master", inferred_bridge);
                const FdbKey key{bridge, mac};
                if ((item.contains("dev") && dev != port) || bridge != inferred_bridge) {
                    ambiguous_fdb.insert(key);
                    ambiguous_fdb.emplace(inferred_bridge, mac);
                    if (links.contains(dev)) ambiguous_fdb.emplace(links.at(dev).master, mac);
                    continue;
                }
                if (!links.contains(bridge) || links.at(bridge).kind != "bridge") continue;
                // Permanent bridge-master entries are local, not forwarding entries.
                if (!flags.is_array() || std::any_of(flags.begin(), flags.end(), [](const Json& flag) {
                        return flag != "master";
                    }) || state == "permanent" || host_interfaces.at(port).mac == mac ||
                    (state != "" && state != "static" && state != "reachable")) {
                    ambiguous_fdb.insert(key);
                    continue;
                }
                auto [existing, inserted] = fdb.emplace(key, std::pair{port,
                    Origin{file.string(), pointer, item.dump(), 0}});
                if (!inserted && existing->second.first != port) ambiguous_fdb.insert(key);
            }
        }
    }
    const auto networks = capture(docker, "networks", origin);
    const auto containers = capture(docker, "containers", origin);
    if (networks) read_networks(*networks, resolve(docker.at("networks")));
    if (!docker.contains("namespaces")) snapshot.findings.add("missing", "Docker namespace mapping required", origin);
    else if (containers) read_containers(*containers, docker.at("namespaces"), resolve(docker.at("containers")));
}

void Reader::read_routes() {
    for (const auto& [id, captured] : captures) {
        auto& node = snapshot.model.nodes.at(id);
        std::set<std::pair<IPv4, unsigned>> prefixes;
        for (const auto& [item, provenance] : captured.routes) {
            const auto dst = item.at("dst").get<std::string>();
            const auto gateway = item.value("gateway", "");
            if (ipv6(dst) || ipv6(gateway) || item.value("family", "") == "inet6") continue;
            const std::string type = item.value("type", "unicast");
            const auto table = item.value("table", Json("main"));
            const auto flags = item.value("flags", Json::array());
            if ((table != "main" && table != 254) || type != "unicast" || item.contains("multipath") ||
                item.contains("nexthops") || item.contains("nhid") || item.contains("via") ||
                item.contains("encap") || item.contains("tos") || item.contains("from") || !flags.empty()) {
                snapshot.findings.add("unsupported", "non-main, special or policy-dependent IPv4 route", provenance);
                continue;
            }
            const auto prefix = parse_prefix(dst == "default" ? "0.0.0.0/0" : dst);
            const auto device = item.value("dev", "");
            if (!node.interfaces.contains(device)) {
                snapshot.findings.add("missing", "route output interface is not captured: " + device, provenance);
                continue;
            }
            if (!prefixes.emplace(prefix.range().first, prefix.length).second)
                snapshot.findings.add("unsupported", "multiple IPv4 routes have the same destination prefix", provenance);
            const auto& iface = node.interfaces.at(device);
            if (!iface.peer && !iface.bridge && !iface.attachment) {
                snapshot.findings.add("missing", "route output has no resolved next-hop peer: " + device, provenance);
                continue;
            }
            const auto next_hop = gateway.empty() ? std::optional<IPv4>{} : parse_ipv4(gateway);
            auto matches = [&](IPv4 address) {
                return next_hop ? address == *next_hop :
                    prefix.length != 0 && prefix.range().contains(address);
            };
            bool resolved = false;
            if (iface.peer) {
                const auto& peer = snapshot.model.nodes.at(iface.peer->node).interfaces.at(iface.peer->interface);
                resolved = std::any_of(peer.addresses.begin(), peer.addresses.end(),
                    [&](const Prefix& addr) { return matches(addr.address); });
            } else {
                const auto gateway = iface.attachment.value_or(Location{id, device});
                const auto& peer = snapshot.model.nodes.at(gateway.node).interfaces.at(gateway.interface);
                resolved = std::any_of(peer.addresses.begin(), peer.addresses.end(),
                    [&](const Prefix& addr) { return matches(addr.address); }) ||
                    std::any_of(peer.bridge->stations.begin(), peer.bridge->stations.end(),
                    [&](const auto& item) { return matches(item.first); });
            }
            if (!resolved) {
                snapshot.findings.add("conflict", "route gateway or on-link prefix does not match the captured peer",
                                      provenance);
                continue;
            }
            node.routes.push_back({prefix, device, {provenance.at("file"), provenance.at("pointer"), item.dump(), 0}, next_hop});
            snapshot.inventory["routes"].push_back({{"node", id}, {"destination", dst}, {"interface", device},
                                                    {"gateway", gateway}, {"source", provenance}});
        }
        std::stable_sort(node.routes.begin(), node.routes.end(), [](const Route& a, const Route& b) {
            return a.prefix.length > b.prefix.length;
        });
    }
}

void Reader::validate_addresses() {
    std::map<IPv4, Location> seen;
    for (const auto& [id, node] : snapshot.model.nodes) {
        for (const auto& [name, iface] : node.interfaces) {
            const auto& link = captures.at(id).links.at(name);
            auto& item = snapshot.inventory["interfaces"][id][name];
            item = {{"ifindex", link.index}, {"link_index", link.remote_index}, {"kind", link.kind},
                    {"master", link.master}, {"up", link.up}, {"mac", iface.mac}, {"addresses", Json::array()},
                    {"link_source", source(captures.at(id).link_file, "/" + std::to_string(link.row))},
                    {"address_source", captures.at(id).address_rows.contains(name) ?
                        source(captures.at(id).addr_file, "/" + std::to_string(captures.at(id).address_rows.at(name))) :
                        Json(nullptr)}};
            for (const auto& addr : iface.addresses) {
                const auto formatted = format_ipv4(addr.address);
                item["addresses"].push_back(formatted + "/" + std::to_string(addr.length));
                if (!loopback(addr.address) && !seen.emplace(addr.address, Location{id, name}).second)
                    snapshot.findings.add("conflict", "overlapping IPv4 address ownership: " + formatted,
                                          item.at("address_source"));
            }
        }
    }
    std::set<std::tuple<std::string, std::string, unsigned>> published;
    std::set<std::pair<std::string, unsigned>> wildcard, explicit_binding;
    for (const auto& port : snapshot.publications) {
        if (ipv6(port.host_ip)) continue;
        const auto ip = port.host_ip.empty() ? std::string("0.0.0.0") : format_ipv4(parse_ipv4(port.host_ip));
        const auto socket = std::pair{port.protocol, port.published};
        if (!published.emplace(port.protocol, ip, port.published).second ||
            (ip == "0.0.0.0" ? explicit_binding.contains(socket) : wildcard.contains(socket)))
            snapshot.findings.add("conflict", "overlapping observed Docker publication", port.source);
        (ip == "0.0.0.0" ? wildcard : explicit_binding).insert(socket);
        if (ip != "0.0.0.0" && (!seen.contains(parse_ipv4(ip)) || seen.at(parse_ipv4(ip)).node != snapshot.host) &&
            !loopback(parse_ipv4(ip)))
            snapshot.findings.add("missing", "published IPv4 host binding lacks captured host ownership", port.source);
    }
}

void Reader::read_collection() {
    if (!input_data.contains("collection")) return;
    const auto origin = source(path, "/collection");
    const auto evidence = capture(input_data, "collection", origin);
    if (!evidence) return;
    const auto status = evidence->value("status", "");
    require(evidence->at("schema") == 1 && (status == "captured" || status == "incomplete"),
            "invalid capture completeness report");
    const auto file = resolve(input_data.at("collection"));
    snapshot.inventory["collection"] = {{"source", source(file)}, {"status", status},
        {"started", evidence->value("started", "")}, {"finished", evidence->value("finished", "")}};
    const auto& issues = array(evidence->at("issues"));
    require((status == "incomplete") == !issues.empty(), "inconsistent capture completeness report");
    const auto files = evidence->value("files", Json::object());
    auto collected = [&](const std::string& name) -> std::optional<Path> {
        if (!files.contains(name) || Path(name).filename() != name) return std::nullopt;
        const auto candidate = file.parent_path() / name;
        if (!std::filesystem::is_regular_file(candidate)) return std::nullopt;
        return candidate;
    };
    auto setting = [&](const std::string& name) -> std::optional<unsigned> {
        const auto asset = collected(name);
        if (!asset) return std::nullopt;
        std::istringstream stream(input::read(*asset));
        unsigned value = 0;
        if (!(stream >> value) || value > 2 || !(stream >> std::ws).eof()) return std::nullopt;
        return value;
    };
    const Json normal_rules = Json::array({{{"priority", 0}, {"src", "all"}, {"table", "local"}},
        {{"priority", 32766}, {"src", "all"}, {"table", "main"}},
        {{"priority", 32767}, {"src", "all"}, {"table", "default"}}});
    for (auto& [name, node] : snapshot.model.nodes) {
        const auto rules = collected(name + "-rules.json");
        const auto routes = collected(name + "-all-routes.json");
        if (!rules || !routes || input::json(*rules) != normal_rules ||
            std::none_of(input_data.at("nodes").begin(), input_data.at("nodes").end(),
                [&](const Json& n) { return n.at("id") == name && n.value("routing", "") == "main-only"; }))
            continue;
        bool simple = true;
        std::vector<Prefix> local;
        std::set<std::pair<IPv4, unsigned>> local_prefixes;
        const auto all_routes = input::json(*routes);
        for (const auto& entry : array(all_routes)) {
            const auto table = entry.value("table", "main");
            if (table == "main") continue;
            const auto type = entry.value("type", "");
            if (table != "local" || (type != "local" && type != "broadcast") ||
                entry.value("protocol", "") != "kernel" || !node.interfaces.contains(entry.value("dev", ""))) {
                simple = false;
                break;
            }
            if (type == "local") {
                const auto prefix = parse_prefix(entry.at("dst"));
                const auto& iface = node.interfaces.at(entry.at("dev").get<std::string>());
                if (!local_prefixes.emplace(prefix.range().first, prefix.length).second ||
                    !std::any_of(iface.addresses.begin(), iface.addresses.end(), [&](const Prefix& addr) {
                    return (prefix.length == 32 && addr.address == prefix.address) ||
                        (prefix.range().first == addr.range().first && prefix.length == addr.length &&
                         loopback(addr.address) &&
                         captures.at(name).links.at(entry.at("dev").get<std::string>()).loopback_device);
                })) {
                    simple = false;
                    break;
                }
                local.push_back(prefix);
            }
        }
        if (!local.empty())
            for (const auto& [device, iface] : node.interfaces)
                for (const auto& address : iface.addresses)
                    if (!local_prefixes.contains({address.address, 32})) simple = false;
        if (simple && !local.empty()) {
            node.local_fib = std::move(local);
            if (name == snapshot.host) {
                std::vector<std::string> loopbacks;
                for (const auto& [device, link] : captures.at(name).links)
                    if (link.loopback_device && link.up) loopbacks.push_back(device);
                if (loopbacks.size() == 1) node.local_output_loopback = loopbacks.front();
            }
        }
        const auto localnet_all = setting(name + "-route-localnet-all.txt");
        for (auto& [device, iface] : node.interfaces) {
            const auto key = name + "-route-localnet-" + device + ".txt";
            const auto localnet_device = setting(key);
            if (!localnet_all || *localnet_all > 1 || !localnet_device || *localnet_device > 1) continue;
            iface.route_localnet = *localnet_all || *localnet_device;
            iface.route_localnet_source = Origin{collected(key)->string(), "effective route_localnet",
                "OR(all=" + std::to_string(*localnet_all) + ", " + device + "=" +
                std::to_string(*localnet_device) + ")", 0};
        }
        const auto all = setting(name + "-rp-filter-all.txt");
        if (!all || !simple) continue;
        for (auto& [device, iface] : node.interfaces) {
            const auto key = name + "-rp-filter-" + device + ".txt";
            if (const auto mode = setting(key)) {
                const auto asset = *collected(key);
                iface.rp_filter = std::max(*all, *mode);
                iface.rp_filter_source = Origin{asset.string(), "effective rp_filter",
                    "max(all=" + std::to_string(*all) + ", " + device + "=" + std::to_string(*mode) + ")", 0};
            }
        }
    }
    const auto nft = collected(snapshot.host + "-nft.json");
    if (setting(snapshot.host + "-bridge-iptables.txt") == 1 && nft && collected("bridge-links.json") &&
        collected(snapshot.host + "-legacy.rules") && input_data.contains("docker") &&
        input_data.at("docker").value("bridge_netfilter", "") != "disabled" &&
        input_data.at("docker").value("bridge_projection", "") == "captured-unicast" &&
        input_data.at("docker").value("publication_path", "") == "captured-firewall" &&
        !snapshot.model.nodes.at(snapshot.host).unsupported_table &&
        snapshot.inventory.at("firewalls").contains(snapshot.host) &&
        snapshot.inventory.at("firewalls").at(snapshot.host).at("format") == "iptables-save") {
        const auto hooks = input::json(*nft);
        active_bridge_hooks = std::all_of(hooks.at("nftables").begin(), hooks.at("nftables").end(), [](const Json& entry) {
            if (!entry.contains("table")) return true;
            const auto family = entry.at("table").value("family", "");
            return family == "ip" || family == "ip6";
        });
    }
    std::size_t issue_row = 0;
    for (const auto& issue : issues) {
        const std::string category = issue.at("category"), message = issue.at("message");
        require(category == "missing" || category == "unsupported", "invalid collection issue category");
        const auto issue_origin = source(file, "/issues/" + std::to_string(issue_row++));
        constexpr std::string_view rp = "reverse-path filtering enabled on ";
        if (category == "unsupported" && message.starts_with(rp)) {
            const auto node = snapshot.model.nodes.find(issue.value("node", ""));
            const auto device = message.substr(rp.size());
            if (node != snapshot.model.nodes.end()) {
                const auto iface = node->second.interfaces.find(device);
                if (iface != node->second.interfaces.end() && iface->second.rp_filter_source) continue;
                if (device == "all" && std::all_of(node->second.interfaces.begin(), node->second.interfaces.end(),
                    [](const auto& item) { return item.second.rp_filter_source.has_value(); })) continue;
            }
        }
        if (category == "unsupported" && active_bridge_hooks && issue.value("node", "") == snapshot.host &&
            message == "bridge hook coverage is unconfirmed or active") continue;
        snapshot.findings.add(category, message, issue_origin);
    }
}

Snapshot Reader::run() {
    input::keys(input_data, {"schema", "host", "nodes", "links", "zones", "docker", "collection"});
    require(input_data.at("schema") == 1, "unsupported snapshot manifest schema");
    snapshot.host = input_data.at("host");
    snapshot.inventory = {{"interfaces", Json::object()}, {"links", Json::array()},
        {"routes", Json::array()}, {"firewalls", Json::object()}, {"docker_networks", Json::object()},
        {"containers", Json::object()}, {"unpublished", Json::array()}};
    snapshot.assumptions.push_back({{"detail", "saved IPv4 main FIBs, namespace state and firewall declarations describe one instant"},
                                    {"source", source(path)}});
    std::size_t row = 0;
    for (const auto& node : array(input_data.at("nodes")))
        read_node(node, source(path, "/nodes/" + std::to_string(row++)));
    require(captures.contains(snapshot.host), "manifest host has no captured namespace");
    read_collection();
    connect_links(input_data.value("links", Json::array()));
    if (input_data.contains("docker")) read_docker(input_data.at("docker"));
    const auto zones = input_data.value("zones", Json::object());
    require(zones.is_object(), "zones must be an object");
    for (const auto& [name, members] : zones.items()) {
        require(!name.empty() && !snapshot.networks.contains(name), "empty zone or zone conflicts with a Docker network");
        for (const auto& item : array(members)) {
            const auto member = location(item);
            if (!captures.contains(member.node) || !captures.at(member.node).links.contains(member.interface))
                snapshot.findings.add("missing", "zone references an uncaptured interface", source(path, "/zones/" + name));
            else add_membership(name, member.node, member.interface);
        }
    }
    read_routes();
    validate_addresses();
    std::sort(snapshot.publications.begin(), snapshot.publications.end(),
              [](const auto& left, const auto& right) { return left.key() < right.key(); });
    return std::move(snapshot);
}

} // namespace

void Findings::add(std::string_view category, std::string_view message, const Json& source) {
    entries.push_back({{"category", category}, {"message", message}, {"source", source}});
}

bool Findings::has(std::string_view category) const {
    return std::any_of(entries.begin(), entries.end(), [&](const Json& item) { return item.at("category") == category; });
}

std::string Findings::status() const {
    return has("conflict") ? "invalid" : entries.empty() ? "ready" : "unknown";
}

Json Snapshot::report() const {
    Json result{{"schema", 1}, {"status", findings.status()}, {"host", host}, {"scope", "offline routed IPv4"},
                {"inventory", inventory}, {"services", services}, {"networks", networks},
                {"assumptions", assumptions}, {"findings", findings.entries}, {"publications", Json::array()}};
    for (const auto& binding : publications)
        result["publications"].push_back({{"node", binding.node}, {"service", binding.service},
            {"host_ip", binding.host_ip}, {"protocol", binding.protocol}, {"published", binding.published},
            {"target", binding.target}, {"source", binding.source}});
    bool needs_snapshot = false;
    for (const auto& [id, node] : model.nodes)
        for (const auto& [name, iface] : node.interfaces)
            needs_snapshot |= iface.attachment.has_value() || iface.bridge.has_value() || iface.masquerade_source.has_value();
    if (needs_snapshot) result["model_export"] = "bridge or MASQUERADE evidence requires snapshot replay";
    if (findings.status() == "ready" && !needs_snapshot) {
        Json normalized = Json::array();
        for (const auto& [id, node] : model.nodes) {
            Json interfaces = Json::array(), routes = Json::array();
            for (const auto& [name, iface] : node.interfaces) {
                Json addresses = Json::array();
                for (const auto& addr : iface.addresses)
                    addresses.push_back(format_ipv4(addr.address) + "/" + std::to_string(addr.length));
                Json entry{{"id", name}, {"addresses", std::move(addresses)}};
                if (iface.peer) entry["peer"] = {{"node", iface.peer->node}, {"interface", iface.peer->interface}};
                interfaces.push_back(std::move(entry));
            }
            for (const auto& route : node.routes)
                routes.push_back({{"out", route.interface}, {"prefix", format_ipv4(route.prefix.range().first) +
                                                           "/" + std::to_string(route.prefix.length)}});
            Json entry{{"id", id}, {"forwarding", node.forwarding}, {"interfaces", std::move(interfaces)},
                       {"routes", std::move(routes)}};
            const auto& firewalls = inventory.at("firewalls");
            if (firewalls.contains(id)) {
                const auto& saved = firewalls.at(id);
                entry[saved.at("format") == "iptables-save" ? "iptables" : "nftables"] =
                    std::filesystem::absolute(saved.at("source").at("file").get<std::string>()).lexically_normal().string();
            }
            normalized.push_back(std::move(entry));
        }
        result["model"] = {{"nodes", std::move(normalized)}};
    }
    return result;
}

Snapshot load_snapshot(const std::filesystem::path& path) { return Reader(path).run(); }

} // namespace netproof::infra
