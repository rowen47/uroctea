#include "infra.hpp"

#include <yaml-cpp/yaml.h>
#include <algorithm>
#include <set>
#include <stdexcept>

namespace netproof::infra {
namespace {

using Path = std::filesystem::path;
using input::require;

Json yaml_value(const YAML::Node& node, unsigned depth, std::size_t& budget, std::size_t& scalar_bytes) {
    require(depth <= 48 && budget != 0, "Compose YAML exceeds expansion or nesting limits");
    --budget;
    auto consume_scalar = [&](const std::string& value) {
        require(value.size() <= scalar_bytes, "Compose YAML exceeds expanded scalar size limit");
        scalar_bytes -= value.size();
    };
    if (node.IsNull()) return nullptr;
    if (node.IsScalar()) {
        consume_scalar(node.Scalar());
        return node.Scalar();
    }
    if (node.IsSequence()) {
        Json result = Json::array();
        for (const auto& entry : node) result.push_back(yaml_value(entry, depth + 1, budget, scalar_bytes));
        return result;
    }
    require(node.IsMap(), "invalid Compose YAML node");
    Json result = Json::object();
    for (const auto& entry : node) {
        require(entry.first.IsScalar(), "Compose YAML keys must be scalar");
        const auto& key = entry.first.Scalar();
        consume_scalar(key);
        require(!result.contains(key), "duplicate Compose YAML key: " + key);
        require(key != "<<", "YAML merge keys are outside the Compose subset");
        result[key] = yaml_value(entry.second, depth + 1, budget, scalar_bytes);
    }
    return result;
}

Json read_compose(const Path& path) {
    if (path.extension() == ".json") return input::json(path);
    require(path.extension() == ".yaml" || path.extension() == ".yml", "Compose input requires a JSON or YAML extension");
    const auto docs = YAML::LoadAll(input::read(path));
    require(docs.size() == 1, "Compose input must contain one YAML document");
    std::size_t budget = 65536;
    std::size_t scalar_bytes = 8 * 1024 * 1024;
    return yaml_value(docs.front(), 0, budget, scalar_bytes);
}

std::string scalar(const Json& value) {
    if (value.is_string()) return value.get<std::string>();
    require(value.is_number_integer(), "expected a Compose string or integer");
    return value.dump();
}

bool boolean(const Json& object, const std::string& key) {
    if (!object.contains(key)) return false;
    if (object.at(key).is_boolean()) return object.at(key);
    const auto value = scalar(object.at(key));
    require(value == "true" || value == "false", "invalid Compose boolean: " + key);
    return value == "true";
}

std::optional<unsigned> port(const std::string& value) {
    if (value.empty() || value.find_first_not_of("0123456789") != std::string::npos) return std::nullopt;
    const auto result = input::number(std::string_view(value), 65535);
    return result ? std::optional(result) : std::nullopt;
}

std::optional<Json> publication(const Json& value) {
    std::string host, published, target, protocol = "tcp";
    if (value.is_object()) {
        if (!value.contains("target") || !value.contains("published") ||
            value.value("mode", "host") != "host") return std::nullopt;
        host = value.value("host_ip", "");
        published = scalar(value.at("published"));
        target = scalar(value.at("target"));
        protocol = value.value("protocol", "tcp");
    } else {
        auto spec = scalar(value);
        const auto slash = spec.find('/');
        if (slash != std::string::npos) {
            protocol = spec.substr(slash + 1);
            spec.resize(slash);
        }
        const auto last = spec.rfind(':');
        if (last == std::string::npos) return std::nullopt;
        target = spec.substr(last + 1);
        spec.resize(last);
        const auto first = spec.find(':');
        if (first == std::string::npos) published = spec;
        else {
            host = spec.substr(0, first);
            published = spec.substr(first + 1);
        }
    }
    const auto hp = port(published), cp = port(target);
    if (!hp || !cp || (protocol != "tcp" && protocol != "udp")) return std::nullopt;
    if (!host.empty()) {
        if (host.find_first_not_of("0123456789.") != std::string::npos) return std::nullopt;
        host = format_ipv4(parse_ipv4(host));
    }
    return Json{{"host_ip", host}, {"published", *hp}, {"target", *cp}, {"protocol", protocol}};
}

bool references_variables(const Json& data) {
    if (data.is_string()) return data.get_ref<const std::string&>().find('$') != std::string::npos;
    if (!data.is_structured()) return false;
    for (const auto& [key, value] : data.items())
        if (key.find('$') != std::string::npos || references_variables(value)) return true;
    return false;
}

} // namespace

Json inspect_compose(const std::filesystem::path& path, const Snapshot* runtime) {
    const auto data = read_compose(path);
    require(data.is_object() && data.at("services").is_object(), "Compose services must be a mapping");
    Findings findings;
    auto origin = [&](const std::string& section) { return Json{{"file", path.string()}, {"pointer", section}}; };
    for (const char* key : {"include", "models"})
        if (data.contains(key)) findings.add("unsupported", std::string("Compose ") + key, origin("/" + std::string(key)));

    std::map<std::string, std::vector<Prefix>> subnets;
    Json networks = Json::object(), services = Json::object();
    auto declared = data.value("networks", Json::object());
    require(declared.is_object(), "Compose networks must be a mapping");
    for (const auto& [name, raw] : declared.items()) {
        const auto value = raw.is_null() ? Json::object() : raw;
        require(value.is_object(), "invalid Compose network declaration");
        const auto provenance = origin("/networks/" + name);
        const auto driver = value.value("driver", "bridge");
        const auto actual = value.value("name", name);
        if (driver != "bridge" || value.contains("external") || value.contains("driver_opts") ||
            value.contains("enable_ipv6") || references_variables(value))
            findings.add("unsupported", "network driver, options, interpolation or external resolution outside subset",
                         provenance);
        Json ranges = Json::array();
        if (value.contains("ipam")) {
            const auto& ipam = value.at("ipam");
            const auto configs = ipam.value("config", Json::array());
            require(configs.is_array(), "Compose IPAM config must be an array");
            for (const auto& item : configs) {
                if (!item.contains("subnet")) continue;
                const auto subnet = scalar(item.at("subnet"));
                if (subnet.find_first_of(":$") != std::string::npos) {
                    findings.add("unsupported", "nonliteral or non-IPv4 Compose subnet", provenance);
                    continue;
                }
                const auto prefix = parse_prefix(subnet);
                subnets[name].push_back(prefix);
                ranges.push_back(subnet);
            }
            if (ipam.contains("driver") || ipam.contains("options"))
                findings.add("unsupported", "custom Compose IPAM", provenance);
        }
        networks[name] = {{"declared_name", actual}, {"driver", driver}, {"internal", boolean(value, "internal")},
                          {"name_explicit", value.contains("name")}, {"subnets", std::move(ranges)}, {"source", provenance}};
    }

    std::set<std::pair<std::string, IPv4>> assigned;
    for (const auto& [name, value] : data.at("services").items()) {
        require(value.is_object(), "Compose service must be a mapping");
        const auto provenance = origin("/services/" + name);
        for (const char* key : {"network_mode", "extends", "profiles", "links", "external_links", "deploy"})
            if (value.contains(key)) findings.add("unsupported", std::string("Compose service option ") + key, provenance);
        Json membership = Json::object();
        const auto declared_networks = value.value("networks", Json(nullptr));
        if (declared_networks.is_null() && !value.contains("network_mode")) {
            membership["default"] = nullptr;
            if (!networks.contains("default"))
                networks["default"] = {{"implicit", true}, {"driver", "bridge"}, {"internal", false}};
        } else if (declared_networks.is_array()) {
            for (const auto& network : declared_networks) {
                const auto id = network.get<std::string>();
                require(!membership.contains(id), "duplicate Compose network membership");
                membership[id] = nullptr;
            }
        } else if (!declared_networks.is_null()) {
            require(declared_networks.is_object(), "invalid Compose service networks");
            for (const auto& [id, config] : declared_networks.items()) {
                require(config.is_null() || config.is_object(), "invalid Compose membership");
                membership[id] = config.is_null() ? Json(nullptr) : config.value("ipv4_address", Json(nullptr));
                if (config.is_object()) {
                    for (const auto& [key, ignored] : config.items())
                        if (key != "ipv4_address" && key != "aliases")
                            findings.add("unsupported", "Compose network endpoint option " + key, provenance);
                }
            }
        }
        for (const auto& [network, address] : membership.items()) {
            if (!networks.contains(network))
                findings.add("conflict", "service references undeclared Compose network " + network, provenance);
            if (address.is_null()) continue;
            const auto text = scalar(address);
            if (text.find('$') != std::string::npos) {
                findings.add("unsupported", "nonliteral Compose interface address", provenance);
                continue;
            }
            const auto ip = parse_ipv4(text);
            if (!assigned.emplace(network, ip).second)
                findings.add("conflict", "duplicate Compose static address on network " + network, provenance);
            const auto& ranges = subnets[network];
            if (std::none_of(ranges.begin(), ranges.end(), [&](const auto& range) { return range.range().contains(ip); }))
                findings.add("conflict", "static Compose address is outside declared IPAM subnets", provenance);
        }
        const auto entries = value.value("ports", Json::array());
        require(entries.is_array(), "Compose ports must be an array");
        Json ports = Json::array();
        std::size_t index = 0;
        for (const auto& entry : entries) {
            const auto where = origin("/services/" + name + "/ports/" + std::to_string(index++));
            auto parsed = publication(entry);
            if (!parsed) findings.add("unsupported", "dynamic, ranged, non-IPv4 or unsupported port declaration", where);
            else {
                (*parsed)["source"] = where;
                ports.push_back(std::move(*parsed));
            }
        }
        services[name] = {{"networks", std::move(membership)}, {"published_ports", std::move(ports)},
                          {"source", provenance}};
    }
    Json reconciliation = Json::array();
    if (runtime) {
        auto ipv4_host = [](const std::string& host) { return host.empty() ? std::string("0.0.0.0") : host; };
        for (const auto& [service, intent] : services.items()) {
            if (!runtime->services.contains(service)) {
                reconciliation.push_back({{"service", service}, {"finding", "service missing from saved runtime"}});
                continue;
            }
            const auto& nodes = runtime->services.at(service);
            for (const auto& node : nodes) {
                for (const auto& [network, address] : intent.at("networks").items()) {
                    const auto desired = networks.value(network, Json::object());
                    std::string raw_name = desired.value("declared_name", network);
                    const auto project = runtime->inventory.at("containers").at(node).value("compose_project", "");
                    std::vector<const Json*> possible;
                    for (const auto& actual : runtime->inventory.at("docker_networks")) {
                        if (desired.value("name_explicit", false) ? actual.at("name") == raw_name :
                            !project.empty() && actual.value("compose_project", "") == project &&
                            actual.value("compose_network", "") == network)
                            possible.push_back(&actual);
                    }
                    if (possible.empty() && !desired.value("name_explicit", false)) {
                        for (const auto& actual : runtime->inventory.at("docker_networks"))
                            if (actual.at("name") == raw_name) possible.push_back(&actual);
                    }
                    if (possible.size() == 1) {
                        const auto& actual = *possible.front();
                        raw_name = actual.at("name");
                        if (actual.at("internal") != desired.value("internal", false) ||
                            actual.at("driver") != desired.value("driver", "bridge"))
                            reconciliation.push_back({{"service", service}, {"node", node}, {"network", raw_name},
                                {"finding", "declared internal flag or driver differs from observed network"},
                                {"observed_source", actual.at("source")}});
                    } else if (possible.size() > 1) {
                        findings.add("unsupported", "ambiguous observed Compose network name", origin("/networks/" + network));
                        continue;
                    }
                    const auto found = runtime->network_addresses.find({raw_name, node});
                    if (found == runtime->network_addresses.end()) {
                        reconciliation.push_back({{"service", service}, {"node", node}, {"network", raw_name},
                            {"finding", "declared network name not observed; supply resolved runtime network name"}});
                    } else if (address.is_string() && address.get_ref<const std::string&>().find('$') == std::string::npos &&
                               !found->second.contains(parse_ipv4(address))) {
                        reconciliation.push_back({{"service", service}, {"node", node}, {"network", raw_name},
                                                  {"finding", "declared static address differs from observed address"}});
                    }
                }
            }
            for (const auto& declared_port : intent.at("published_ports")) {
                const bool present = std::any_of(runtime->publications.begin(), runtime->publications.end(),
                    [&](const auto& bound) {
                        return service == bound.service && declared_port.at("protocol") == bound.protocol &&
                            declared_port.at("published") == bound.published && declared_port.at("target") == bound.target &&
                            ipv4_host(declared_port.at("host_ip")) == ipv4_host(bound.host_ip);
                    });
                if (!present) reconciliation.push_back({{"service", service}, {"finding", "declared binding not observed"},
                                                        {"declared", declared_port}});
            }
        }
        for (const auto& bound : runtime->publications) {
            if (!services.contains(bound.service) || bound.host_ip.find(':') != std::string::npos) continue;
            const auto& ports = services.at(bound.service).at("published_ports");
            const bool declared_binding = std::any_of(ports.begin(), ports.end(), [&](const Json& item) {
                return item.at("protocol") == bound.protocol && item.at("published") == bound.published &&
                    item.at("target") == bound.target && ipv4_host(item.at("host_ip")) == ipv4_host(bound.host_ip);
            });
            if (!declared_binding) reconciliation.push_back({{"service", bound.service}, {"node", bound.node},
                {"finding", "observed binding not declared"}, {"host_ip", bound.host_ip},
                {"published", bound.published}, {"target", bound.target}, {"source", bound.source}});
        }
    } else {
        findings.add("missing", "runtime snapshot required for network policy verification", origin(""));
    }
    return {{"schema", 1}, {"status", findings.has("conflict") || (runtime && runtime->findings.has("conflict")) ?
                 "invalid" : findings.entries.empty() && runtime && runtime->findings.status() == "ready" ?
                 (reconciliation.empty() ? "ready" : "changed") : "unknown"},
            {"verification", "not_evaluated"}, {"services", std::move(services)}, {"networks", std::move(networks)},
            {"findings", findings.entries}, {"drift", std::move(reconciliation)},
            {"observed", runtime ? runtime->report() : Json(nullptr)}};
}

} // namespace netproof::infra
