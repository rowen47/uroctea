#pragma once

#include "input.hpp"

#include <set>
#include <tuple>

namespace netproof::infra {

struct Findings {
    Json entries = Json::array();

    void add(std::string_view category, std::string_view message, const Json& source);
    bool has(std::string_view category) const;
    std::string status() const;
};

struct Binding {
    std::string node, service, host_ip, protocol;
    unsigned published, target;
    Json source;

    auto key() const { return std::tie(service, node, protocol, target, host_ip, published); }
};

struct Snapshot {
    Model model;
    std::string host;
    std::map<std::string, std::set<std::string>> services, networks;
    std::map<std::pair<std::string, std::string>, std::set<IPv4>> network_addresses;
    std::vector<Binding> publications;
    Json inventory = Json::object();
    Json assumptions = Json::array();
    Findings findings;

    Json report() const;
};

Snapshot load_snapshot(const std::filesystem::path& path);
Json inspect_compose(const std::filesystem::path& path, const Snapshot* runtime = nullptr);
Json infrastructure_policy(const Snapshot& candidate, const std::filesystem::path& path,
                           const Snapshot* baseline = nullptr);
Json diff_snapshots(const Snapshot& before, const Snapshot& after,
                    const std::optional<std::filesystem::path>& policy);

} // namespace netproof::infra
