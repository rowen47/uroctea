#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

namespace netproof {

using Json = nlohmann::json;
using IPv4 = std::uint32_t;
using Port = std::uint16_t;
using Protocol = std::uint8_t;

struct Interval {
    std::uint32_t first, last;
    bool contains(std::uint32_t value) const { return first <= value && value <= last; }
};

struct Prefix {
    IPv4 address;
    unsigned length;
    Interval range() const;
};

struct Packet {
    IPv4 source, destination;
    Port source_port, destination_port;
    Protocol protocol;
    bool operator==(const Packet&) const = default;
};

struct Location {
    std::string node, interface;
    bool operator==(const Location&) const = default;
};

enum class Field { source, destination, source_port, destination_port, protocol };
constexpr std::size_t field_count = 5;
using PacketClass = std::array<Interval, field_count>;

struct Test {
    Field field;
    Interval range;
    bool inverted{};
};

enum class Profile { unspecified, tcp_syn, udp_first };
enum class ConnectionState : unsigned { new_ = 1, established = 2, related = 4, invalid = 8 };
enum class Direction { original, reply };

struct ConnectionPredicate {
    unsigned states{};
    bool invert_states{};
    std::optional<Direction> direction;
    bool invert_direction{};
    std::vector<Test> original;
};

struct Predicate {
    std::vector<Test> headers;
    std::optional<std::string> ingress, egress;
    bool invert_ingress{}, invert_egress{};
    std::optional<ConnectionPredicate> connection{};
    bool never{};
    bool require_egress{};
    std::optional<bool> local_source{}, local_destination{};
};

struct Origin {
    std::string file, section, text;
    std::size_t line{};
};

enum class Action { accept, drop, reject, jump, go_to, return_, dnat, snat, masquerade, next, unknown };

struct Rule {
    Predicate predicate;
    Action action{Action::unknown};
    std::string target, uncertainty;
    IPv4 address{};
    std::optional<Port> port;
    Origin origin;
};

struct Chain {
    std::optional<Action> policy;
    Origin origin;
    std::vector<Rule> rules;
};

struct Table {
    std::map<std::string, Chain> chains;
};

struct NativeHook {
    std::string table, chain, hook;
    int priority;
    bool nat;
};

struct Neighbor {
    std::string mac;
    Origin origin;
};

struct BridgeStation {
    Location endpoint;
    std::string mac, port;
    std::optional<Origin> fdb;
};

struct Bridge {
    std::map<IPv4, BridgeStation> stations;
    Origin origin;
    bool plain_unicast{};
    bool ipv4_hooks{};
};

struct Interface {
    std::vector<Prefix> addresses;
    std::optional<Location> peer;
    std::optional<Location> attachment{};
    std::optional<Bridge> bridge{};
    std::map<IPv4, Neighbor> neighbors{};
    std::string mac{};
    std::optional<Origin> masquerade_source{};
    unsigned rp_filter{};
    std::optional<Origin> rp_filter_source{};
    std::optional<bool> route_localnet{};
    std::optional<Origin> route_localnet_source{};
};

struct Route {
    Prefix prefix;
    std::string interface;
    Origin origin;
    std::optional<IPv4> gateway{};
};

struct Node {
    bool forwarding{};
    std::map<std::string, Interface> interfaces;
    std::vector<Route> routes;
    std::map<std::string, Table> tables;
    std::optional<Origin> unsupported_table;
    std::vector<NativeHook> native_hooks{};
    std::optional<std::vector<Prefix>> local_fib{};
    std::optional<std::string> local_output_loopback{};
};

struct Model {
    std::map<std::string, Node> nodes;
};

enum class Verdict { delivered, wrong_endpoint, drop, reject, no_route, forwarding_disabled, loop, unknown };

struct Event {
    std::string node, stage, detail;
    std::optional<Origin> origin;
    Packet header;
};

struct Trace {
    Location start;
    Packet original, final;
    Verdict verdict;
    Location terminal;
    std::vector<Event> events;
    Profile profile{Profile::unspecified};
};

enum class Expectation { reachable, isolated, always_delivered };

struct Query {
    Location start;
    std::vector<Test> original;
    std::optional<std::string> target;
    std::vector<Test> delivered_header;
    Expectation expect{Expectation::isolated};
    Profile profile{Profile::unspecified};
};

struct Limits {
    std::size_t steps{4096}, hops{128}, chain_depth{64}, probes{10000};
};

struct TraceRequest { Location start; Packet packet; Profile profile{Profile::unspecified}; };

struct ConnectionRequest {
    std::string client, server;
    Packet packet;
};

struct ConnectionTrace {
    Verdict verdict{Verdict::unknown};
    std::string phase, detail;
    std::vector<Trace> packets;
};

enum class ConnectionRequirement { isolated, reachable, always_reachable, no_new_connections };

struct ConnectionPolicy {
    std::string id, client, server;
    Profile profile;
    std::vector<Test> original;
    ConnectionRequirement requirement;
};

IPv4 parse_ipv4(const std::string& text);
Prefix parse_prefix(const std::string& text);
std::string format_ipv4(IPv4 address);
Model load_model(const std::filesystem::path& path);
Query load_query(const std::filesystem::path& path);
TraceRequest load_trace_request(const std::filesystem::path& path);
ConnectionRequest load_connection_request(const std::filesystem::path& path);
std::vector<ConnectionPolicy> load_connection_policies(const std::filesystem::path& path);
void import_nftables(Node& node, const std::filesystem::path& path);
void import_iptables(Node& node, const std::filesystem::path& path);

Trace trace(const Model& model, const Location& start, Packet packet, Limits limits = {});
Trace trace_profile(const Model& model, const TraceRequest& request, Limits limits = {});
ConnectionTrace connect(const Model& model, const ConnectionRequest& request, Limits limits = {});
Json verify(const Model& model, const Query& query, Limits limits = {});
Json compare(const Model& before, const Model& after, const Query& query, Limits limits = {});
Json check_connections(const Model& model, const std::vector<ConnectionPolicy>& policies,
                       const Model* baseline = nullptr, Limits limits = {});
Json to_json(const Trace& trace);
Json to_json(const ConnectionTrace& connection);
Json to_json(Packet packet);
std::string explain(const Trace& trace);

} // namespace netproof
