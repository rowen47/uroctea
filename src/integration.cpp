#include "infra.hpp"

#include <algorithm>
#include <tuple>

namespace netproof::infra {
namespace {

using input::require;

using EndpointSet = std::map<std::string, std::set<IPv4>>;
using Destination = std::tuple<std::string, IPv4, unsigned>;
using DestinationSet = std::map<Destination, Json>;

bool usable(IPv4 address) {
    return address != 0 && (address >> 24) != 127 && (address >> 24) < 224;
}

EndpointSet endpoints(const Snapshot& snapshot, const Json& selector) {
    input::keys(selector, {"service", "network", "all_services", "on_network"});
    const auto scope = selector.value("on_network", "");
    require(selector.size() == (selector.contains("on_network") ? 2 : 1) &&
            (!selector.contains("on_network") || (selector.contains("service") && !scope.empty())),
            "select exactly one service, network, or all_services; on_network qualifies a service");
    EndpointSet result;
    if (selector.contains("network")) {
        const std::string name = selector.at("network");
        if (!snapshot.networks.contains(name)) return result;
        for (const auto& node : snapshot.networks.at(name))
            result[node] = snapshot.network_addresses.at({name, node});
        return result;
    }
    std::set<std::string> nodes;
    if (selector.contains("service")) {
        const std::string name = selector.at("service");
        if (snapshot.services.contains(name)) nodes = snapshot.services.at(name);
    } else {
        require(selector.at("all_services") == true, "all_services must be true");
        for (const auto& [unused, members] : snapshot.services) nodes.insert(members.begin(), members.end());
    }
    for (const auto& id : nodes) {
        if (!scope.empty()) {
            const auto found = snapshot.network_addresses.find({scope, id});
            if (found != snapshot.network_addresses.end()) result[id] = found->second;
            continue;
        }
        for (const auto& [unused, iface] : snapshot.model.nodes.at(id).interfaces)
            for (const auto& addr : iface.addresses)
                if (usable(addr.address)) result[id].insert(addr.address);
    }
    return result;
}

void merge(EndpointSet& result, const EndpointSet& other) {
    for (const auto& [node, addresses] : other)
        result[node].insert(addresses.begin(), addresses.end());
}

Json binding_json(const Binding& port) {
    return {{"node", port.node}, {"service", port.service}, {"host_ip", port.host_ip},
        {"protocol", port.protocol}, {"published", port.published}, {"target", port.target}, {"source", port.source}};
}

DestinationSet destinations(const Snapshot& snapshot, const Json& selector, bool published,
                            unsigned target_port, const std::string& protocol, bool& unmodeled_binding) {
    DestinationSet result;
    const auto selected = endpoints(snapshot, selector);
    require(!published || !selector.contains("on_network"),
            "published policy targets cannot qualify an endpoint network: the binding lacks backend address evidence");
    if (!published) {
        for (const auto& [node, addresses] : selected) {
            for (const auto& address : addresses) {
                if (!usable(address)) continue;
                for (const auto& [iface, item] : snapshot.model.nodes.at(node).interfaces)
                    if (std::any_of(item.addresses.begin(), item.addresses.end(),
                                    [&](const Prefix& prefix) { return prefix.address == address; }))
                        result[{node, address, target_port}].push_back(
                            snapshot.inventory.at("interfaces").at(node).at(iface).at("address_source"));
            }
        }
        return result;
    }
    for (const auto& port : snapshot.publications) {
        if (!selected.contains(port.node) || port.protocol != protocol ||
            (target_port && target_port != port.target) || port.host_ip.find(':') != std::string::npos) continue;
        const auto bind = port.host_ip.empty() ? 0 : parse_ipv4(port.host_ip);
        if (bind && !usable(bind)) {
            unmodeled_binding = true;
            continue;
        }
        bool found = false;
        for (const auto& [iface, item] : snapshot.model.nodes.at(snapshot.host).interfaces) {
            for (const auto& addr : item.addresses) {
                if (!usable(addr.address) || (bind && addr.address != bind)) continue;
                found = true;
                result[{port.node, addr.address, port.published}].push_back(binding_json(port));
            }
        }
        unmodeled_binding |= !found;
    }
    return result;
}

ConnectionRequirement requirement(const std::string& value) {
    if (value == "no_connection") return ConnectionRequirement::isolated;
    if (value == "some_connection") return ConnectionRequirement::reachable;
    if (value == "all_connections") return ConnectionRequirement::always_reachable;
    if (value == "no_new_connections") return ConnectionRequirement::no_new_connections;
    throw std::runtime_error("unknown infrastructure requirement: " + value);
}

Json publication_policy(const Snapshot& candidate, const Json& entry,
                        const std::filesystem::path& file, std::size_t index) {
    input::keys(entry, {"id", "to", "access", "require", "protocol", "target_port", "host_ips"});
    const std::string requested = entry.at("require");
    require(requested == "no_publication" || requested == "allowed_bindings",
            "binding policy requires no_publication or allowed_bindings");
    const auto& selector = entry.at("to");
    input::keys(selector, {"service", "network", "all_services"});
    require(selector.size() == 1, "binding policy requires one service or network selector");
    std::set<std::string> selected;
    if (selector.contains("all_services")) {
        require(selector.at("all_services") == true, "all_services must be true");
        for (const auto& [name, nodes] : candidate.services) selected.insert(nodes.begin(), nodes.end());
    } else {
        const auto& groups = selector.contains("service") ? candidate.services : candidate.networks;
        auto found = groups.find(selector.begin().value().get<std::string>());
        if (found != groups.end()) selected = found->second;
    }
    const auto protocol = entry.value("protocol", "");
    require(protocol.empty() || protocol == "tcp" || protocol == "udp" || protocol == "sctp",
            "invalid binding policy protocol");
    const auto port = input::number(entry.value("target_port", Json(0)), 65535);
    std::set<std::string> allowed;
    if (requested == "allowed_bindings") {
        const auto& list = entry.at("host_ips");
        require(list.is_array() && !list.empty(), "allowed_bindings requires a nonempty host_ips array");
        for (const auto& item : list) allowed.insert(format_ipv4(parse_ipv4(item.get<std::string>())));
    } else require(!entry.contains("host_ips"), "no_publication does not use host_ips");

    Json issues = Json::array(), bindings = Json::array(), violations = Json::array();
    if (selected.empty()) issues.push_back({{"category", "missing"}, {"message", "binding target did not resolve"}});
    if (candidate.findings.status() != "ready")
        issues.push_back({{"category", "incomplete_snapshot"}, {"message", "publication evidence is incomplete"}});
    for (const auto& binding : candidate.publications) {
        if (!selected.contains(binding.node) || (!protocol.empty() && protocol != binding.protocol) ||
            (port && port != binding.target)) continue;
        bindings.push_back(binding_json(binding));
        const auto address = binding.host_ip.empty() ? "0.0.0.0" : binding.host_ip;
        if (requested == "no_publication" || !allowed.contains(address))
            violations.push_back(bindings.back());
    }
    return {{"id", entry.at("id")}, {"access", "binding"}, {"require", requested},
            {"status", !violations.empty() ? "violated" : !issues.empty() ? "unknown" : "satisfied"},
            {"source", {{"file", file.string()}, {"pointer", "/policies/" + std::to_string(index)}}},
            {"bindings", std::move(bindings)}, {"violations", std::move(violations)},
            {"issues", std::move(issues)}, {"cases", Json::array()}};
}

Json evaluate(const Snapshot& candidate, const Snapshot* baseline, const Json& entry,
              const std::filesystem::path& file, std::size_t index) {
    input::keys(entry, {"id", "from", "to", "except_services", "access", "protocol",
                        "target_port", "source_ports", "require"});
    const std::string id = entry.at("id");
    require(!id.empty(), "empty infrastructure policy id");
    const std::string access = entry.at("access");
    require(access == "direct" || access == "published", "access must be direct or published");
    const auto protocol = entry.value("protocol", "tcp");
    require(protocol == "tcp" || protocol == "udp", "infrastructure policy protocol must be tcp or udp");
    const auto target_port = input::number(entry.value("target_port", Json(0)), 65535);
    require(target_port || access == "published", "direct policy requires a nonzero target_port");
    const auto requested = requirement(entry.at("require"));
    require(requested != ConnectionRequirement::no_new_connections || baseline,
            "no_new_connections requires a baseline snapshot");
    const Interval ports = entry.contains("source_ports") ?
        input::ports(entry.at("source_ports").get<std::string>()) : Interval{1, 65535};
    require(ports.first != 0, "source_ports must exclude port zero");
    const auto& from = entry.at("from");
    const auto& to = entry.at("to");

    Json issues = Json::array(), reports = Json::array();
    Json output{{"id", id}, {"source", {{"file", file.string()}, {"pointer", "/policies/" + std::to_string(index)}}},
                {"require", entry.at("require")}, {"access", access}};
    EndpointSet clients = endpoints(candidate, from);
    if (baseline) merge(clients, endpoints(*baseline, from));
    const auto exceptions = entry.value("except_services", Json::array());
    require(exceptions.is_array(), "except_services must be an array");
    for (const auto& except : exceptions) {
        const Json selector{{"service", except}};
        EndpointSet excluded = endpoints(candidate, selector);
        if (baseline) merge(excluded, endpoints(*baseline, selector));
        if (excluded.empty()) issues.push_back({{"category", "missing"}, {"message", "excluded service not resolved"},
                                                {"service", except}});
        for (const auto& [client, addresses] : excluded) clients.erase(client);
    }

    bool unmodeled_binding = false;
    auto targets = destinations(candidate, to, access == "published", target_port, protocol, unmodeled_binding);
    if (baseline) {
        auto previous = destinations(*baseline, to, access == "published", target_port, protocol, unmodeled_binding);
        for (auto& [target, provenance] : previous) {
            auto& merged = targets[target];
            for (auto& item : provenance)
                if (std::find(merged.begin(), merged.end(), item) == merged.end()) merged.push_back(std::move(item));
        }
    }
    if (clients.empty()) issues.push_back({{"category", "missing"}, {"message", "no modeled client matched the scope"}});
    if (targets.empty()) issues.push_back({{"category", "missing"}, {"message", "no modeled destination tuple matched the scope"}});
    if (unmodeled_binding) issues.push_back({{"category", "unsupported"}, {"message", "IPv4 publication cannot be projected onto captured routed addresses"}});
    if (candidate.findings.status() != "ready" || (baseline && baseline->findings.status() != "ready"))
        issues.push_back({{"category", "incomplete_snapshot"}, {"message", "capture findings prevent definitive evaluation"}});

    std::vector<ConnectionPolicy> queries;
    std::vector<Json> scope;
    if (issues.empty()) {
        for (const auto& [client, addresses] : clients) {
            for (const auto& [target, evidence] : targets) {
                const auto& [server, destination, port] = target;
                if (client == server) {
                    issues.push_back({{"category", "unsupported"}, {"message", "same-node connection is outside the routed model"},
                                      {"node", client}});
                    continue;
                }
                if (!candidate.model.nodes.contains(client) || !candidate.model.nodes.contains(server) ||
                    (baseline && (!baseline->model.nodes.contains(client) || !baseline->model.nodes.contains(server)))) {
                    issues.push_back({{"category", "missing"}, {"message", "endpoint absent from a comparison snapshot"},
                                      {"client", client}, {"server", server}});
                    continue;
                }
                if (addresses.empty()) issues.push_back({{"category", "missing"}, {"message", "client scope lacks routed IPv4 addresses"},
                                                         {"client", client}});
                for (const auto address : addresses) {
                    require(queries.size() < 4096, "infrastructure policy exceeds 4096 modeled endpoint tuples");
                    if (!usable(address)) continue;
                    queries.push_back({id + "/" + std::to_string(queries.size() + 1), client, server,
                        protocol == "tcp" ? Profile::tcp_syn : Profile::udp_first,
                        {{Field::source, {address,address}}, {Field::destination, {destination,destination}},
                         {Field::source_port, ports}, {Field::destination_port, {port,port}}}, requested});
                    scope.push_back({{"client", client}, {"server", server}, {"source", format_ipv4(address)},
                        {"destination", format_ipv4(destination)}, {"port", port}, {"protocol", protocol},
                        {"destination_evidence", evidence}});
                }
            }
        }
        if (!queries.empty()) {
            reports = check_connections(candidate.model, queries, baseline ? &baseline->model : nullptr).at("policies");
            for (std::size_t i = 0; i < reports.size(); ++i) reports[i]["scope"] = scope[i];
        }
    }

    const bool some = requested == ConnectionRequirement::reachable;
    bool satisfied = false, violated = false, unknown = !issues.empty() || reports.empty();
    for (const auto& item : reports) {
        satisfied |= item.at("status") == "satisfied";
        violated |= item.at("status") == "violated";
        unknown |= item.at("status") == "unknown";
    }
    // A definite existential witness or a definite universal counterexample
    // remains valid even when other tuples are unresolved.
    if (some) output["status"] = satisfied ? "satisfied" : unknown ? "unknown" : "violated";
    else output["status"] = violated ? "violated" : unknown ? "unknown" : "satisfied";
    output["issues"] = std::move(issues);
    output["cases"] = std::move(reports);
    return output;
}

} // namespace

Json infrastructure_policy(const Snapshot& candidate, const std::filesystem::path& path,
                           const Snapshot* baseline) {
    const auto data = input::json(path);
    input::keys(data, {"schema", "policies"});
    require(data.at("schema") == 1 && data.at("policies").is_array() &&
            !data.at("policies").empty(), "expected a nonempty schema 1 policy array");
    require(data.at("policies").size() <= 128, "too many infrastructure policies in one report");
    Json evaluated = Json::array();
    std::set<std::string> ids;
    bool unknown = false, violated = false;
    for (const auto& entry : data.at("policies")) {
        require(ids.insert(entry.at("id")).second, "duplicate infrastructure policy ID");
        require(!entry.at("id").get<std::string>().empty(), "empty infrastructure policy id");
        auto result = entry.at("access") == "binding" ? publication_policy(candidate, entry, path, evaluated.size()) :
            evaluate(candidate, baseline, entry, path, evaluated.size());
        violated |= result.at("status") == "violated";
        unknown |= result.at("status") == "unknown";
        evaluated.push_back(std::move(result));
    }
    const bool invalid = candidate.findings.status() == "invalid" ||
                         (baseline && baseline->findings.status() == "invalid");
    return {{"schema", 1}, {"status", invalid ? "invalid" : violated ? "violated" : unknown ? "unknown" : "satisfied"},
            {"scope", "captured routed IPv4 connection tuples within the model"}, {"policies", std::move(evaluated)},
            {"candidate_findings", candidate.findings.entries}, {"candidate_assumptions", candidate.assumptions},
            {"baseline_findings", baseline ? baseline->findings.entries : Json::array()},
            {"baseline_assumptions", baseline ? baseline->assumptions : Json::array()}};
}

Json diff_snapshots(const Snapshot& before, const Snapshot& after,
                    const std::optional<std::filesystem::path>& policy) {
    Json added = Json::array(), removed = Json::array(), changed_bindings = Json::array();
    auto present = [](const auto& ports, const Binding& wanted) {
        return std::any_of(ports.begin(), ports.end(), [&](const Binding& item) { return item.key() == wanted.key(); });
    };
    for (const auto& port : after.publications)
        if (!present(before.publications, port)) added.push_back(binding_json(port));
    for (const auto& port : before.publications)
        if (!present(after.publications, port)) removed.push_back(binding_json(port));

    using Key = std::tuple<std::string, std::string, std::string, unsigned, unsigned>;
    auto groups = [](const auto& ports) {
        std::map<Key, std::set<std::string>> result;
        for (const auto& port : ports)
            result[{port.service, port.node, port.protocol, port.target, port.published}].insert(port.host_ip);
        return result;
    };
    const auto old_groups = groups(before.publications), new_groups = groups(after.publications);
    for (const auto& [key, old_addresses] : old_groups) {
        if (!new_groups.contains(key) || new_groups.at(key) == old_addresses) continue;
        const auto& [service, node, protocol, target, port] = key;
        changed_bindings.push_back({{"service", service}, {"node", node}, {"protocol", protocol},
            {"target", target}, {"published", port}, {"before", old_addresses}, {"after", new_groups.at(key)}});
    }

    const bool metadata_changed = !added.empty() || !removed.empty();
    const bool metadata_complete = before.findings.status() == "ready" && after.findings.status() == "ready";
    Json result{{"schema", 1}, {"status", "unknown"}, {"behavior", "unknown"},
        {"scope", "observed publication metadata and selected modeled IPv4 exchanges"},
        {"publications", {{"added", std::move(added)}, {"removed", std::move(removed)},
                          {"changed_host_bindings", std::move(changed_bindings)}, {"complete", metadata_complete}}},
        {"baseline_findings", before.findings.entries}, {"candidate_findings", after.findings.entries}};
    const bool invalid = before.findings.status() == "invalid" || after.findings.status() == "invalid";
    if (invalid) result["status"] = "invalid";
    if (policy) {
        auto report = infrastructure_policy(after, *policy, &before);
        bool changed = false, uncertain = !metadata_complete || report.at("status") == "unknown";
        for (const auto& rule : report.at("policies")) {
            uncertain |= !rule.at("issues").empty();
            for (const auto& instance : rule.at("cases")) {
                const auto& comparison = instance.at("comparison");
                uncertain |= comparison.at("complete") == false;
                for (const auto& difference : comparison.at("changes"))
                    for (const auto& label : difference.at("labels")) changed |= label != "unknown";
            }
        }
        result["behavior"] = changed ? "changed" : uncertain ? "unknown" : "equivalent";
        result["behavior_complete"] = !uncertain;
        result["status"] = invalid ? "invalid" : changed || (metadata_complete && metadata_changed) ? "changed" :
            report.at("status") == "violated" ? "violated" : uncertain ? "unknown" : "equivalent";
        result["policy"] = std::move(report);
    } else if (!invalid && metadata_complete && metadata_changed) {
        result["status"] = "changed";
    }
    return result;
}

} // namespace netproof::infra
