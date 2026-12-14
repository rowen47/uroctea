#include "netproof/netproof.hpp"
#include "input.hpp"

#include <algorithm>
#include <limits>
#include <sstream>
#include <span>
#include <stdexcept>
#include <string_view>

namespace netproof {
namespace {

constexpr std::size_t index(Field field) { return static_cast<std::size_t>(field); }
constexpr Interval loopback_range{0x7f000000, 0x7fffffff};

PacketClass singleton(Packet packet) {
    return {{{packet.source, packet.source}, {packet.destination, packet.destination},
        {packet.source_port, packet.source_port}, {packet.destination_port, packet.destination_port},
        {packet.protocol, packet.protocol}}};
}

Packet first(const PacketClass& box) {
    return {box[0].first, box[1].first, static_cast<Port>(box[2].first),
        static_cast<Port>(box[3].first), static_cast<Protocol>(box[4].first)};
}

bool has_ports(Protocol proto) { return proto == 6 || proto == 17; }
bool uses_port(Field field) { return field == Field::source_port || field == Field::destination_port; }

struct Split {
    Field field;
    std::uint32_t boundary;
};

struct Domain {
    const PacketClass& box;

    bool test(Field field, Interval range) const {
        const auto values = box.at(index(field));
        if (values.last < range.first || values.first > range.last) return false;
        if (values.first < range.first) throw Split{field, range.first};
        if (values.last > range.last) throw Split{field, range.last + 1};
        return true;
    }

    bool test(const Test& term) const {
        if (uses_port(term.field) && !has_ports(static_cast<Protocol>(box[4].first))) return false;
        return test(term.field, term.range) != term.inverted;
    }
};

struct Translation {
    std::optional<IPv4> destination;
    std::optional<Port> port;
    std::optional<IPv4> source{};
    std::optional<Port> source_port{};
    bool flipped{};

    static Translation fixed(Packet packet) {
        return {packet.destination, packet.destination_port, packet.source, packet.source_port};
    }

    Packet apply(Packet original) const {
        if (flipped) {
            std::swap(original.source, original.destination);
            std::swap(original.source_port, original.destination_port);
        }
        if (destination) original.destination = *destination;
        if (port) original.destination_port = *port;
        if (source) original.source = *source;
        if (source_port) original.source_port = *source_port;
        return original;
    }

    Field axis(Field field) const {
        if (!flipped) return field;
        if (field == Field::source) return Field::destination;
        if (field == Field::destination) return Field::source;
        if (field == Field::source_port) return Field::destination_port;
        if (field == Field::destination_port) return Field::source_port;
        return field;
    }

    Translation reverse() const {
        return {source, source_port, destination, port, !flipped};
    }

    bool match(Domain domain, const Test& term) const {
        if (uses_port(term.field) && !has_ports(static_cast<Protocol>(domain.box[4].first))) return false;
        if (term.field == Field::destination && destination)
            return term.range.contains(*destination) != term.inverted;
        if (term.field == Field::destination_port && port)
            return term.range.contains(*port) != term.inverted;
        if (term.field == Field::source && source)
            return term.range.contains(*source) != term.inverted;
        if (term.field == Field::source_port && source_port)
            return term.range.contains(*source_port) != term.inverted;
        return domain.test({axis(term.field), term.range, term.inverted});
    }

    bool equal(Domain domain, const Translation& other) const {
        if (flipped != other.flipped) throw std::logic_error("comparing tuples from different leg directions");
        auto same = [&](Field field, auto left, auto right) {
            if (left == right) return true;
            if (left && right) return false;
            std::uint32_t value = left ? *left : *right;
            return domain.test(axis(field), {value, value});
        };
        return same(Field::destination, destination, other.destination) &&
               same(Field::destination_port, port, other.port) &&
               same(Field::source, source, other.source) &&
               same(Field::source_port, source_port, other.source_port);
    }
};

struct Result {
    Verdict verdict;
    Location terminal;
    Translation translation;
};

struct Stop { Verdict verdict; };

enum class Leg { initial, reply, ack };

struct Binding {
    Translation original, routed, wire;
    const Origin* dnat{};
    const Origin* snat{};
    bool reply_seen{};
};

using Bindings = std::map<std::string, Binding>;

const char* profile_name(Profile profile) {
    if (profile == Profile::tcp_syn) return "tcp_syn";
    if (profile == Profile::udp_first) return "udp_first";
    return "unspecified";
}

std::string action_name(Action action) {
    switch (action) {
    case Action::accept: return "accept";
    case Action::drop: return "drop";
    case Action::reject: return "reject";
    case Action::jump: return "jump";
    case Action::go_to: return "goto";
    case Action::return_: return "return";
    case Action::dnat: return "dnat";
    case Action::snat: return "snat";
    case Action::masquerade: return "masquerade";
    case Action::next: return "continue";
    case Action::unknown: return "unknown";
    }
    throw std::logic_error("invalid action");
}

std::string verdict_name(Verdict verdict) {
    switch (verdict) {
    case Verdict::delivered: return "delivered";
    case Verdict::wrong_endpoint: return "wrong_endpoint";
    case Verdict::drop: return "drop";
    case Verdict::reject: return "reject";
    case Verdict::no_route: return "no_route";
    case Verdict::forwarding_disabled: return "forwarding_disabled";
    case Verdict::loop: return "loop";
    case Verdict::unknown: return "unknown";
    }
    throw std::logic_error("invalid verdict");
}

// Index only chains whose tests before destination port are identical, whose port
// intervals are ordered and disjoint, and whose matching rules terminate the chain.
struct ChainIndexes {
    std::map<const Chain*, std::vector<Interval>> chains;

    const std::vector<Interval>& get(const Chain& chain) {
        auto [position, inserted] = chains.try_emplace(&chain);
        auto& entries = position->second;
        if (!inserted || chain.rules.size() < 16) return entries;
        const auto& prefix = chain.rules.front().predicate.headers;
        if (prefix.empty()) return entries;
        for (const auto& rule : chain.rules) {
            const auto& pred = rule.predicate;
            const auto& tests = pred.headers;
            const bool terminal = rule.action == Action::accept || rule.action == Action::drop ||
                rule.action == Action::reject || rule.action == Action::dnat || rule.action == Action::snat;
            if (!terminal || pred.ingress || pred.egress || pred.connection || pred.never ||
                pred.local_source || pred.local_destination ||
                pred.require_egress || tests.size() != prefix.size() ||
                tests.back().field != Field::destination_port || tests.back().inverted ||
                (!entries.empty() && entries.back().last >= tests.back().range.first) ||
                !std::equal(tests.begin(), tests.end() - 1, prefix.begin(), [](const auto& a, const auto& b) {
                    return a.field == b.field && a.inverted == b.inverted &&
                        a.range.first == b.range.first && a.range.last == b.range.last;
                })) {
                entries.clear();
                break;
            }
            entries.push_back(tests.back().range);
        }
        return entries;
    }
};

struct LinkResult {
    std::optional<Location> peer;
    std::string detail;
    const Origin* origin{};
    const Origin* neighbor{};
    std::optional<Location> bridge_ingress{};
};

LinkResult resolve_link(const Model& model, const Location& output, const Route& route,
                        Domain domain, const Translation& packet) {
    const auto& iface = model.nodes.at(output.node).interfaces.at(output.interface);
    if (iface.peer) return {*iface.peer, "direct routed adjacency"};
    if (!iface.attachment && !iface.bridge) return {{}, "output interface has no modeled peer"};
    const auto gateway = iface.attachment.value_or(output);
    const auto& owner = model.nodes.at(gateway.node);
    const auto& device = owner.interfaces.at(gateway.interface);
    if (!device.bridge) return {{}, "bridge attachment lacks topology evidence"};
    const auto& bridge = *device.bridge;
    if (!bridge.plain_unicast || owner.unsupported_table)
        return {{}, "bridge filtering, VLAN or hook behavior is unresolved", &bridge.origin};
    auto selected = [&](IPv4 address) {
        return route.gateway ? *route.gateway == address :
            packet.match(domain, {Field::destination, {address, address}});
    };
    auto neighbor = [&](IPv4 address, const std::string& mac) -> const Neighbor* {
        auto found = iface.neighbors.find(address);
        return found != iface.neighbors.end() && found->second.mac == mac ? &found->second : nullptr;
    };
    if (iface.attachment) {
        for (const auto& address : device.addresses) {
            if (!selected(address.address)) continue;
            if (const auto* evidence = neighbor(address.address, device.mac))
                return {gateway, "Ethernet destination " + device.mac + " is the bridge gateway",
                        &evidence->origin};
            return {{}, "gateway MAC is missing or disagrees with saved neighbor evidence", &bridge.origin};
        }
    }
    for (const auto& [address, station] : bridge.stations) {
        if (!selected(address)) continue;
        if (station.endpoint == output)
            return {{}, "self-directed or hairpin bridge traffic is outside the model", &bridge.origin};
        const auto* evidence = neighbor(address, station.mac);
        if (!station.fdb || !evidence)
            return {{}, "missing or conflicting neighbor/FDB evidence for bridge unicast", &bridge.origin};
        return {station.endpoint, "Ethernet destination " + station.mac + " via bridge port " +
            station.port + (iface.attachment ? (bridge.ipv4_hooks ? " (L2 via IPv4 bridge hooks)" :
                " (L2, bypasses gateway IPv4 hooks)") : " (routed egress)"),
            &*station.fdb, &evidence->origin, iface.attachment && bridge.ipv4_hooks ?
                std::optional(gateway) : std::nullopt};
    }
    return {{}, "unknown unicast destination on captured bridge", &bridge.origin};
}

struct Execution {
    const Model& model;
    Domain domain;
    Location here;
    Limits limits;
    std::vector<Event>* events;
    Translation translation{};
    std::string egress;
    std::size_t steps{};
    Profile profile{Profile::unspecified};
    Bindings* bindings{};
    Leg leg{Leg::initial};
    Translation node_original{};
    const Origin* dnat{};
    const Origin* snat{};
    Action allowed_nat{Action::unknown};
    ChainIndexes* indexes{};

    Packet current() const { return translation.apply(first(domain.box)); }

    void event(std::string_view stage, std::string_view detail, const Origin* origin = nullptr) {
        if (events) events->push_back({here.node, std::string(stage), std::string(detail),
            origin ? std::optional<Origin>(*origin) : std::nullopt, current()});
    }

    void charge(std::size_t count) {
        if (count > limits.steps - steps) {
            event("limit", "execution step budget exhausted");
            throw Stop{Verdict::unknown};
        }
        steps += count;
    }

    void tick() { charge(1); }

    bool matches(const Rule& rule) {
        const auto& predicate = rule.predicate;
        if (predicate.never) return false;
        if (predicate.require_egress && egress.empty()) return false;
        if (predicate.ingress && (here.interface == *predicate.ingress) == predicate.invert_ingress)
            return false;
        if (predicate.egress && (egress == *predicate.egress) == predicate.invert_egress)
            return false;
        if (!std::all_of(predicate.headers.begin(), predicate.headers.end(),
                         [&](const auto& term) { return translation.match(domain, term); })) return false;
        if (predicate.local_source || predicate.local_destination) {
            const auto& local = model.nodes.at(here.node).local_fib;
            if (!local) {
                event("addrtype", "LOCAL requires a captured kernel local routing table", &rule.origin);
                throw Stop{Verdict::unknown};
            }
            auto local_address = [&](Field field) {
                return std::any_of(local->begin(), local->end(), [&](const Prefix& prefix) {
                    return translation.match(domain, {field, prefix.range()});
                });
            };
            if ((predicate.local_source && *predicate.local_source != local_address(Field::source)) ||
                (predicate.local_destination && *predicate.local_destination != local_address(Field::destination)))
                return false;
        }
        if (!predicate.connection) return true;
        if (profile == Profile::unspecified) {
            event("conntrack", "packet has no modeled connection state", &rule.origin);
            throw Stop{Verdict::unknown};
        }
        const auto& ct = *predicate.connection;
        const auto state = leg == Leg::initial ? ConnectionState::new_ : ConnectionState::established;
        const auto direction = leg == Leg::reply ? Direction::reply : Direction::original;
        if (ct.states && (bool(ct.states & static_cast<unsigned>(state)) == ct.invert_states)) return false;
        if (ct.direction && (direction == *ct.direction) == ct.invert_direction) return false;
        return std::all_of(ct.original.begin(), ct.original.end(),
                           [&](const auto& term) { return node_original.match(domain, term); });
    }

    Action chain(const Table& table, const std::string& name, const std::string& stage,
                 std::vector<std::string>& active) {
        tick();
        const auto& program = table.chains.at(name);
        if (std::find(active.begin(), active.end(), name) != active.end()) {
            event(stage, "chain loop at " + name, &program.origin);
            throw Stop{Verdict::loop};
        }
        // The hard ceiling protects library callers that request a larger recursive depth.
        if (active.size() >= std::min(limits.chain_depth, std::size_t{128})) {
            event("limit", "chain depth budget exhausted", &program.origin);
            throw Stop{Verdict::unknown};
        }
        active.push_back(name);
        auto action = rules(table, program, stage, active);
        active.pop_back();
        return action;
    }

    Action rules(const Table& table, const Chain& program, const std::string& stage,
                 std::vector<std::string>& active) {
        std::span<const Rule> candidates(program.rules);
        if (indexes) {
            const auto& entries = indexes->get(program);
            if (!entries.empty()) {
                // Preserve the logical step budget as if skipped rules were visited.
                if (steps == limits.steps) tick();
                const auto& prefix = program.rules.front().predicate.headers;
                const bool guard = std::all_of(prefix.begin(), prefix.end() - 1,
                    [&](const auto& term) { return translation.match(domain, term); });
                auto found = entries.end();
                if (guard && has_ports(static_cast<Protocol>(domain.box[4].first))) {
                    const auto port_axis = translation.axis(Field::destination_port);
                    const auto original = domain.box[index(port_axis)];
                    const auto ports = translation.port ? Interval{*translation.port, *translation.port} : original;
                    found = std::lower_bound(entries.begin(), entries.end(), ports.first,
                        [](Interval entry, unsigned port) { return entry.last < port; });
                    if (found != entries.end() && found->first > ports.last) found = entries.end();
                }
                const auto offset = static_cast<std::size_t>(found - entries.begin());
                charge(offset);
                candidates = found == entries.end() ? candidates.last(0) : candidates.subspan(offset, 1);
            }
        }
        for (const auto& rule : candidates) {
            tick();
            if (!matches(rule)) {
                event(stage, "no match", &rule.origin);
                continue;
            }
            if (events) event(stage, "match " + action_name(rule.action) +
                  (rule.target.empty() ? "" : " " + rule.target), &rule.origin);
            switch (rule.action) {
            case Action::jump:
            case Action::go_to: {
                const auto next = chain(table, rule.target, stage, active);
                if (next != Action::return_ || rule.action == Action::go_to) return next;
                break;
            }
            case Action::unknown:
                event(stage, rule.uncertainty, &rule.origin);
                throw Stop{Verdict::unknown};
            case Action::dnat:
                if (allowed_nat != Action::dnat) {
                    event(stage, "DNAT outside modeled destination translation hook", &rule.origin);
                    throw Stop{Verdict::unknown};
                }
                translation.destination = rule.address;
                if (rule.port) translation.port = rule.port;
                dnat = &rule.origin;
                event(stage, "translated destination", &rule.origin);
                return Action::accept;
            case Action::masquerade: {
                const auto& node = model.nodes.at(here.node);
                const auto out = node.interfaces.find(egress);
                if (allowed_nat != Action::snat || profile == Profile::unspecified ||
                    out == node.interfaces.end() || !out->second.masquerade_source ||
                    out->second.addresses.size() != 1 ||
                    node_original.match(domain, {Field::source, {0, 0}}) ||
                    translation.match(domain, {Field::source_port, {0, 0}})) {
                    event(stage, "MASQUERADE needs a stable single global egress address and fresh collision-free flow",
                          &rule.origin);
                    throw Stop{Verdict::unknown};
                }
                translation.source = out->second.addresses.front().address;
                snat = &rule.origin;
                event(stage, "MASQUERADE source (port preserved in collision-free profile)", &rule.origin);
                event(stage, "captured egress address selected", &*out->second.masquerade_source);
                return Action::accept;
            }
            case Action::snat:
                if (allowed_nat != Action::snat || profile == Profile::unspecified) {
                    event(stage, "fixed SNAT requires profiled first-packet POSTROUTING", &rule.origin);
                    throw Stop{Verdict::unknown};
                }
                translation.source = rule.address;
                if (rule.port) translation.source_port = rule.port;
                snat = &rule.origin;
                event(stage, "translated source (collision-free binding)", &rule.origin);
                return Action::accept;
            case Action::next:
                break;
            default:
                return rule.action;
            }
        }
        event(stage, "end of chain " + active.back(), &program.origin);
        return Action::return_;
    }

    void hook(const Node& node, const std::string& table_name, const std::string& name,
              bool allow_translation = true) {
        auto table = node.tables.find(table_name);
        if (table == node.tables.end() || !table->second.chains.contains(name)) return;
        const auto permission = table_name == "nat" && (name == "PREROUTING" || name == "OUTPUT") ? Action::dnat :
            table_name == "nat" && name == "POSTROUTING" ? Action::snat : Action::unknown;
        base_chain(table->second, name, table_name + "/" + name,
                   allow_translation ? permission : Action::unknown);
    }

    void base_chain(const Table& table, const std::string& name, const std::string& stage,
                    Action permission) {
        allowed_nat = permission;
        const auto& base = table.chains.at(name);
        std::vector<std::string> active;
        auto action = chain(table, name, stage, active);
        if (action == Action::return_) {
            action = base.policy.value();
            event(stage, "default policy " + action_name(action), &base.origin);
        }
        if (action == Action::drop) throw Stop{Verdict::drop};
        if (action == Action::reject) throw Stop{Verdict::reject};
    }

    template<class Rewrite>
    void native_path(const Node& node, std::string_view hook_name, Binding* binding,
                     int rewrite_priority, Rewrite rewrite) {
        bool pending = binding != nullptr;
        for (const auto& item : node.native_hooks) {
            if (item.hook != hook_name) continue;
            if (pending && item.priority > rewrite_priority) {
                rewrite();
                pending = false;
            }
            if (item.nat && binding) continue;
            const auto allowed = !item.nat ? Action::unknown :
                hook_name == "prerouting" ? Action::dnat : Action::snat;
            base_chain(node.tables.at(item.table), item.chain, item.table + "/" + item.chain, allowed);
        }
        if (pending) rewrite();
    }

    Binding* established_binding() {
        auto found = bindings->find(here.node);
        if (found != bindings->end()) {
            auto& binding = found->second;
            if ((leg == Leg::reply && translation.equal(domain, binding.wire.reverse())) ||
                (leg == Leg::ack && binding.reply_seen && translation.equal(domain, binding.original))) return &binding;
        }
        event("conntrack", "no matching modeled binding for this node, tuple and direction");
        throw Stop{Verdict::unknown};
    }

    void reuse_before_route(const Binding& binding) {
        if (leg == Leg::reply && binding.snat) {
            translation.destination = binding.routed.source;
            translation.port = binding.routed.source_port;
            event("nat/PREROUTING", "reversed source binding before routing", binding.snat);
        } else if (leg == Leg::ack && binding.dnat) {
            translation.destination = binding.routed.destination;
            translation.port = binding.routed.port;
            event("nat/PREROUTING", "reused destination binding", binding.dnat);
        }
    }

    void reuse_after_filter(Binding& binding, bool local) {
        if (leg == Leg::reply) {
            if (binding.dnat) {
                translation.source = binding.original.destination;
                translation.source_port = binding.original.port;
                event(local ? "nat/INPUT" : "nat/POSTROUTING", "reversed destination binding", binding.dnat);
            }
            binding.reply_seen = true;
        } else if (binding.snat) {
            translation.source = binding.wire.source;
            translation.source_port = binding.wire.source_port;
            event("nat/POSTROUTING", "reused source binding", binding.snat);
        }
    }

    void preroute(const Node& node, Binding* binding) {
        if (!node.native_hooks.empty()) {
            native_path(node, "prerouting", binding, -100, [&] { reuse_before_route(*binding); });
        } else if (binding) {
            reuse_before_route(*binding);
        } else {
            hook(node, "nat", "PREROUTING");
        }
    }

    void finish_node(const Node& node, Binding* binding, Translation routed, bool local) {
        if (!node.native_hooks.empty()) {
            native_path(node, local ? "input" : "postrouting", binding, 100,
                        [&] { reuse_after_filter(*binding, local); });
        } else if (binding) {
            reuse_after_filter(*binding, local);
        } else {
            hook(node, "nat", local ? "INPUT" : "POSTROUTING");
        }
        if (!binding && bindings) bindings->emplace(here.node, Binding{
            node_original, routed, translation, dnat, snat});
    }

    void reverse_path(const Node& node) {
        const auto& in = node.interfaces.at(here.interface);
        if (!in.rp_filter) return;
        const auto* reason = in.rp_filter_source ? &*in.rp_filter_source : nullptr;
        if (in.addresses.empty() || !node.local_fib ||
            translation.match(domain, {Field::source, {0, 0x00ffffff}}) ||
            translation.match(domain, {Field::source, {0x7f000000, 0x7fffffff}}) ||
            translation.match(domain, {Field::source, {0xe0000000, 0xffffffff}}) ||
            std::any_of(node.local_fib->begin(), node.local_fib->end(), [&](const Prefix& prefix) {
                return translation.match(domain, {Field::source, prefix.range()});
            })) {
            event("rp_filter", "source validation outside the ordinary unicast main-FIB profile", reason);
            throw Stop{Verdict::unknown};
        }
        const Route* reverse = nullptr;
        for (const auto& route : node.routes) {
            tick();
            if ((!reverse || reverse->prefix.length < route.prefix.length) &&
                translation.match(domain, {Field::source, route.prefix.range()})) reverse = &route;
        }
        if (!reverse || (in.rp_filter == 1 && reverse->interface != here.interface)) {
            event("rp_filter", !reverse ? "no unicast route to packet source" :
                  "strict mode: best source route uses " + reverse->interface, reason);
            throw Stop{Verdict::drop};
        }
        event("rp_filter", std::string(in.rp_filter == 1 ? "strict" : "loose") +
              " source route via " + reverse->interface, &reverse->origin);
    }

    void check_route_localnet(const Node& node, const std::string& device) {
        if (node.local_output_loopback == device ||
            (!translation.match(domain, {Field::source, loopback_range}) &&
             !translation.match(domain, {Field::destination, loopback_range}))) return;
        const auto& iface = node.interfaces.at(device);
        if (!iface.route_localnet) {
            event("route_localnet", "missing all/interface route_localnet evidence for " + device);
            throw Stop{Verdict::unknown};
        }
        const auto* origin = iface.route_localnet_source ? &*iface.route_localnet_source : nullptr;
        event("route_localnet", *iface.route_localnet ? "loopback address permitted via " + device :
              "loopback address rejected via " + device, origin);
        if (!*iface.route_localnet) throw Stop{Verdict::drop};
    }

    Result run(const std::optional<Location>& bridge_ingress) {
        try {
            std::vector<std::pair<Location, Translation>> visited;
            std::optional<Location> switched;
            if (bridge_ingress) {
                switched = here;
                here = *bridge_ingress;
            }
            while (true) {
                tick();
                egress.clear();
                for (const auto& [location, previous] : visited) {
                    tick();
                    if (here == location && translation.equal(domain, previous)) {
                        event("route", "forwarding loop at ingress " + here.interface);
                        throw Stop{Verdict::loop};
                    }
                }
                if (profile != Profile::unspecified && std::any_of(visited.begin(), visited.end(),
                    [&](const auto& prior) { return prior.first.node == here.node; })) {
                    event("conntrack", "stateful traversal revisits a node");
                    throw Stop{Verdict::unknown};
                }
                if (visited.size() >= limits.hops) {
                    event("limit", "hop budget exhausted");
                    throw Stop{Verdict::unknown};
                }
                visited.emplace_back(here, translation);
                const auto& node = model.nodes.at(here.node);
                event("ingress", "received on " + here.interface);
                if (node.unsupported_table) {
                    event("ingress", "active unsupported table", &*node.unsupported_table);
                    throw Stop{Verdict::unknown};
                }
                dnat = snat = nullptr;
                if (bindings && leg == Leg::initial && bindings->contains(here.node)) {
                    event("conntrack", "initial path reenters an existing modeled binding");
                    throw Stop{Verdict::unknown};
                }
                auto* binding = leg == Leg::initial ? nullptr : established_binding();
                node_original = binding ? binding->original : translation;
                if (profile != Profile::unspecified) {
                    event("conntrack", leg == Leg::initial ? "NEW ORIGINAL" :
                          leg == Leg::reply ? "ESTABLISHED REPLY" : "ESTABLISHED ORIGINAL");
                }
                const auto received = translation;
                preroute(node, binding);
                const auto routed = translation;
                if (switched) {
                    if (!routed.equal(domain, received)) {
                        event("bridge", "bridged destination rewriting requires a new route and MAC lookup");
                        throw Stop{Verdict::unknown};
                    }
                    egress = here.interface;
                    event("bridge", "switched IPv4 FORWARD uses the same logical bridge on both sides");
                    if (node.native_hooks.empty()) hook(node, "filter", "FORWARD");
                    else native_path(node, "forward", nullptr, 0, [] {});
                    finish_node(node, binding, routed, false);
                    if (!translation.equal(domain, routed)) {
                        event("bridge", "bridged source translation is outside the stable switched profile");
                        throw Stop{Verdict::unknown};
                    }
                    here = *switched;
                    switched.reset();
                    continue;
                }
                if (node.local_output_loopback) check_route_localnet(node, here.interface);
                reverse_path(node);
                bool local = false;
                for (const auto& [name, iface] : node.interfaces) {
                    for (const auto& address : iface.addresses) {
                        tick();
                        if (translation.match(domain, {Field::destination,
                            {address.address, address.address}})) {
                            event("route", "local address owned by " + name);
                            local = true;
                            break;
                        }
                    }
                    if (local) break;
                }
                if (local) {
                    hook(node, "filter", "INPUT");
                    finish_node(node, binding, routed, true);
                    event("delivery", "accepted for local IPv4 delivery");
                    return {Verdict::delivered, here, translation};
                }
                if (!node.forwarding) {
                    event("route", "IPv4 forwarding disabled");
                    throw Stop{Verdict::forwarding_disabled};
                }
                const Route* best = nullptr;
                for (const auto& route : node.routes) {
                    tick();
                    if (best && best->prefix.length >= route.prefix.length) continue;
                    if (translation.match(domain, {Field::destination, route.prefix.range()}))
                        best = &route;
                }
                if (!best) {
                    event("route", "no matching destination route");
                    throw Stop{Verdict::no_route};
                }
                egress = best->interface;
                event("route", "selected " + format_ipv4(best->prefix.range().first) + "/" +
                      std::to_string(best->prefix.length) + " via " + egress, &best->origin);
                if (node.native_hooks.empty()) hook(node, "filter", "FORWARD");
                else native_path(node, "forward", nullptr, 0, [] {});
                finish_node(node, binding, routed, false);
                if (egress == here.interface && node.interfaces.at(egress).bridge) {
                    event("bridge", "same-bridge routed hairpin is outside the model");
                    throw Stop{Verdict::unknown};
                }
                const auto next = resolve_link(model, {here.node, egress}, *best, domain, translation);
                if (!next.peer) {
                    event("egress", next.detail + ": " + egress, next.origin);
                    throw Stop{Verdict::unknown};
                }
                if (next.origin) event("bridge", next.detail, next.origin);
                if (next.neighbor) event("bridge", "next-hop MAC confirmed by captured neighbor", next.neighbor);
                event("egress", "sent on " + egress + " to " + next.peer->node + "/" + next.peer->interface);
                here = *next.peer;
            }
        } catch (const Stop& stop) {
            return {stop.verdict, here, translation};
        }
    }
};

Result execute(const Model& model, const Location& start, const PacketClass& box,
               Limits limits, Profile profile = Profile::unspecified,
               std::vector<Event>* events = nullptr, Bindings* bindings = nullptr, Leg leg = Leg::initial,
               Translation initial = {}, ChainIndexes* indexes = nullptr,
               const std::optional<Location>& bridge_ingress = std::nullopt) {
    Execution instance{model, {box}, start, limits, events, initial, {}, 0, profile, bindings, leg};
    instance.indexes = indexes;
    return instance.run(bridge_ingress);
}

void check_start(const Model& model, const Location& start) {
    auto node = model.nodes.find(start.node);
    if (node == model.nodes.end() || !node->second.interfaces.contains(start.interface))
        throw std::runtime_error("invalid ingress: " + start.node + "/" + start.interface);
}

bool selected(Domain domain, const Query& query) {
    if (query.profile == Profile::tcp_syn && !domain.test(Field::protocol, {6, 6})) return false;
    if (query.profile == Profile::udp_first && !domain.test(Field::protocol, {17, 17})) return false;
    return std::all_of(query.original.begin(), query.original.end(),
                       [&](const auto& term) { return domain.test(term); });
}

bool delivered(Domain domain, const Query& query, const Result& result) {
    if (result.verdict != Verdict::delivered ||
        (query.target && result.terminal.node != *query.target)) return false;
    return std::all_of(query.delivered_header.begin(), query.delivered_header.end(),
        [&](const auto& term) { return result.translation.match(domain, term); });
}

struct Stats { std::size_t probes{}, cells{}; bool exhausted{}; };

template<class Select, class Analyze>
Stats partition(Limits limits, Select select, Analyze analyze) {
    constexpr auto ipv4_max = std::numeric_limits<IPv4>::max();
    // Portless protocols use a singleton zero on both port axes.
    std::vector<PacketClass> pending;
    for (const auto& proto : {Interval{18, 255}, {17, 17}, {7, 16}, {6, 6}, {0, 5}}) {
        const unsigned port_max = proto.first == 6 || proto.first == 17 ? 65535 : 0;
        pending.push_back({{{0, ipv4_max}, {0, ipv4_max}, {0, port_max}, {0, port_max}, proto}});
    }
    Stats stats;
    while (!pending.empty() && stats.probes < limits.probes) {
        auto box = pending.back();
        pending.pop_back();
        ++stats.probes;
        try {
            if (select(Domain{box})) {
                analyze(box);
                ++stats.cells;
            }
        } catch (const Split& split) {
            auto upper = box;
            upper[index(split.field)].first = split.boundary;
            box[index(split.field)].last = split.boundary - 1;
            pending.push_back(upper);
            pending.push_back(box);
        }
    }
    stats.exhausted = !pending.empty();
    return stats;
}

struct Evidence {
    std::optional<Packet> delivered, denied, unknown;

    void observe(Verdict verdict, bool reached, Packet packet) {
        auto& item = verdict == Verdict::unknown ? unknown : reached ? delivered : denied;
        if (!item) item = packet;
    }

    std::string status(Expectation expect, bool exhausted) const {
        const bool uncertain = unknown || exhausted;
        if (!delivered && !denied && !uncertain) return "empty_domain";
        if (expect == Expectation::reachable) {
            if (delivered) return "proven";
            return uncertain ? "inconclusive" : "violated";
        }
        if ((expect == Expectation::isolated && delivered) ||
            (expect == Expectation::always_delivered && denied)) return "violated";
        return uncertain ? "inconclusive" : "proven";
    }
};

Json stats_json(Stats stats) {
    return {{"probes", stats.probes}, {"classified_cells", stats.cells},
            {"probe_budget_exhausted", stats.exhausted}};
}

std::string expectation_name(Expectation expect) {
    switch (expect) {
    case Expectation::reachable: return "reachable";
    case Expectation::isolated: return "isolated";
    case Expectation::always_delivered: return "always_delivered";
    }
    throw std::logic_error("invalid expectation");
}

Json origin_json(const Origin& origin) {
    return {{"file", origin.file}, {"line", origin.line}, {"section", origin.section}, {"text", origin.text}};
}

Json location_json(const Location& location) {
    return {{"node", location.node}, {"interface", location.interface}};
}

Json class_json(const PacketClass& box) {
    return {{"src", {format_ipv4(box[0].first), format_ipv4(box[0].last)}},
            {"dst", {format_ipv4(box[1].first), format_ipv4(box[1].last)}},
            {"sport", {box[2].first, box[2].last}}, {"dport", {box[3].first, box[3].last}},
            {"protocol", {box[4].first, box[4].last}}};
}

Json observation(const Result& result) {
    return {{"verdict", verdict_name(result.verdict)}, {"terminal", location_json(result.terminal)},
            {"destination_override", result.translation.destination ?
                Json(format_ipv4(*result.translation.destination)) : Json(nullptr)},
            {"destination_port_override", result.translation.port ?
                Json(*result.translation.port) : Json(nullptr)},
            {"source_override", result.translation.source ?
                Json(format_ipv4(*result.translation.source)) : Json(nullptr)},
            {"source_port_override", result.translation.source_port ?
                Json(*result.translation.source_port) : Json(nullptr)}};
}

Trace run_trace(const Model& model, const TraceRequest& request, Limits limits,
                Bindings* bindings = nullptr, Leg leg = Leg::initial) {
    const auto& [start, packet, profile] = request;
    Trace output{start, packet, packet, Verdict::unknown, start, {}, profile};
    const auto result = execute(model, start, singleton(packet), limits, profile, &output.events, bindings, leg);
    output.final = result.translation.apply(packet);
    output.verdict = result.verdict;
    output.terminal = result.terminal;
    return output;
}

} // namespace

Trace trace(const Model& model, const Location& start, Packet packet, Limits limits) {
    return trace_profile(model, {start, packet}, limits);
}

Trace trace_profile(const Model& model, const TraceRequest& request, Limits limits) {
    check_start(model, request.start);
    const auto packet = request.packet;
    if (!has_ports(packet.protocol) && (packet.source_port || packet.destination_port))
        throw std::runtime_error("non-TCP/UDP packets must have zero ports");
    if ((request.profile == Profile::tcp_syn && packet.protocol != 6) ||
        (request.profile == Profile::udp_first && packet.protocol != 17))
        throw std::runtime_error("packet protocol conflicts with initial packet profile");
    return run_trace(model, request, limits);
}

namespace {

struct Exchange {
    Verdict verdict{Verdict::unknown};
    std::string_view phase{"initial"};
    std::array<Result, 3> legs{};
    std::size_t count{};
};

void validate_endpoints(const Model& model, const std::string& client, const std::string& server) {
    if (client == server || !model.nodes.contains(client) || !model.nodes.contains(server))
        throw std::runtime_error("connect requires distinct modeled client and server nodes");
}

bool owns_source(const Node& node, Domain domain) {
    for (const auto& [name, iface] : node.interfaces)
        for (const auto& address : iface.addresses)
            if (domain.test(Field::source, {address.address, address.address})) return true;
    return false;
}

Exchange exchange(const Model& model, const std::string& client, const std::string& server,
                  Domain domain, Limits limits, ConnectionTrace* trace = nullptr,
                  ChainIndexes* indexes = nullptr) {
    Exchange connection;
    auto detail = [&](const std::string& value) { if (trace) trace->detail = value; };
    const auto proto = static_cast<Protocol>(domain.box[4].first);
    if (!has_ports(proto) || domain.test(Field::source_port, {0, 0}) ||
        domain.test(Field::destination_port, {0, 0})) {
        detail("connection requires TCP or UDP with nonzero ports");
        return connection;
    }
    if (!owns_source(model.nodes.at(client), domain)) {
        detail("client does not own the requested source address");
        return connection;
    }
    const auto profile = proto == 6 ? Profile::tcp_syn : Profile::udp_first;
    Bindings bindings{{client, {}}};
    auto send = [&](const std::string& from, Translation packet, Leg leg) {
        const Location origin{from, ""};
        const auto& node = model.nodes.at(from);
        std::vector<Event> events;
        Execution output{model, domain, origin, limits, trace ? &events : nullptr,
            packet, {}, 0, profile, nullptr, leg};
        output.node_original = leg == Leg::initial ? packet : bindings.at(from).original;
        auto fail = [&](Verdict verdict) {
            connection.legs.at(connection.count++) = {verdict, origin, output.translation};
            if (trace) {
                const auto original = first(domain.box);
                trace->packets.push_back({origin, packet.apply(original), output.translation.apply(original),
                                          verdict, origin, std::move(events), profile});
            }
        };
        auto local = [&] {
            if (node.local_fib && std::any_of(node.local_fib->begin(), node.local_fib->end(), [&](const Prefix& prefix) {
                    return output.translation.match(domain, {Field::destination, prefix.range()});
                })) return true;
            for (const auto& [name, iface] : node.interfaces)
                for (const auto& address : iface.addresses)
                    if (output.translation.match(domain, {Field::destination, {address.address, address.address}}))
                        return true;
            return false;
        };
        auto best_route = [&]() -> const Route& {
            const Route* best = nullptr;
            for (const auto& route : node.routes) {
                output.tick();
                if ((!best || route.prefix.length > best->prefix.length) &&
                    output.translation.match(domain, {Field::destination, route.prefix.range()})) best = &route;
            }
            if (!best) {
                output.event("output", "endpoint has no route for the packet");
                throw Stop{Verdict::no_route};
            }
            return *best;
        };
        try {
            if (node.unsupported_table) {
                output.event("output", "endpoint has an active unsupported table", &*node.unsupported_table);
                throw Stop{Verdict::unknown};
            }
            const bool host_output = leg == Leg::initial && profile == Profile::udp_first &&
                node.local_output_loopback && node.local_fib && node.native_hooks.empty();
            const bool initial_local = local();
            if (initial_local && !host_output) {
                output.event("output", "local output requires captured host local-FIB and supported UDP hooks");
                throw Stop{Verdict::unknown};
            }

            const Route* route = initial_local ? nullptr : &best_route();
            output.egress = route ? route->interface : *node.local_output_loopback;
            if (host_output) {
                const auto output_hook_device = output.egress;
                output.event("output", "initial output route uses " + output.egress, route ? &route->origin : nullptr);
                output.hook(node, "nat", "OUTPUT");
                if (output.dnat && !local()) {
                    route = &best_route();
                    output.egress = route->interface;
                    output.event("output", "route after OUTPUT DNAT uses " + output.egress, &route->origin);
                }
                if (!route || local()) {
                    output.event("output", "local recirculation without remote emission is outside the exchange profile");
                    throw Stop{Verdict::unknown};
                }
                output.check_route_localnet(node, output.egress);
                // LOCAL_OUT's hook state keeps its original output device after skb_dst changes.
                output.egress = output_hook_device;
                output.hook(node, "filter", "OUTPUT");
                output.egress = route->interface;
                const auto routed = output.translation;
                output.hook(node, "nat", "POSTROUTING");
                if (output.translation.match(domain, {Field::source, loopback_range})) {
                    output.event("output", "loopback source has no supported translation for remote emission");
                    throw Stop{Verdict::unknown};
                }
                bindings.at(from) = {packet, routed, output.translation, output.dnat, output.snat};
            } else {
                // Endpoint-only proof. Any reachable translation or unsupported statement stops it.
                try {
                    if (node.native_hooks.empty()) {
                        output.hook(node, "nat", "OUTPUT", false);
                        output.hook(node, "filter", "OUTPUT");
                        output.hook(node, "nat", "POSTROUTING", false);
                    } else {
                        for (const auto hook : {"output", "postrouting"}) {
                            for (const auto& item : node.native_hooks) {
                                if (item.hook != hook) continue;
                                output.base_chain(node.tables.at(item.table), item.chain,
                                                  item.table + "/" + item.chain, Action::unknown);
                            }
                        }
                    }
                } catch (const Stop&) {
                    output.event("output", "endpoint OUTPUT or POSTROUTING can change or block the exchange");
                    throw Stop{Verdict::unknown};
                }
            }

            const auto next = resolve_link(model, {from, route->interface}, *route, domain, output.translation);
            if (!next.peer) {
                output.event("output", next.detail, next.origin ? next.origin : &route->origin);
                throw Stop{Verdict::unknown};
            }
            if (leg == Leg::reply) bindings.at(from).reply_seen = true;
            if (trace) {
                output.event("output", "emitted via " + route->interface, &route->origin);
                if (next.origin) output.event("bridge", next.detail, next.origin);
                if (next.neighbor) output.event("bridge", "next-hop MAC confirmed by captured neighbor", next.neighbor);
            }
            auto result = execute(model, *next.peer, domain.box, limits, profile, trace ? &events : nullptr,
                                  &bindings, leg, output.translation, indexes, next.bridge_ingress);
            if (trace) {
                const auto original = first(domain.box);
                trace->packets.push_back({host_output ? origin : *next.peer, packet.apply(original),
                                         result.translation.apply(original), result.verdict, result.terminal,
                                         std::move(events), profile});
            }
            connection.legs.at(connection.count++) = std::move(result);
        } catch (const Stop& stop) {
            fail(stop.verdict);
        }
    };
    auto reached = [&](const std::string& endpoint) {
        const auto& packet = connection.legs.at(connection.count - 1);
        connection.verdict = packet.verdict;
        if (packet.verdict != Verdict::delivered) return false;
        if (packet.terminal.node == endpoint) return true;
        connection.verdict = model.nodes.at(packet.terminal.node).local_fib ?
            Verdict::wrong_endpoint : Verdict::unknown;
        detail("packet reached local IPv4 INPUT at " + packet.terminal.node + " instead of " + endpoint);
        return false;
    };

    const Translation original;
    send(client, original, Leg::initial);
    if (!reached(server)) return connection;
    const auto backend = connection.legs[0].translation;
    if (!bindings.at(server).original.equal(domain, backend)) {
        connection.verdict = Verdict::unknown;
        detail("translation at a locally receiving server is outside the connection profile");
        return connection;
    }
    connection.phase = "reply";
    send(server, backend.reverse(), Leg::reply);
    if (!reached(client)) return connection;
    if (!connection.legs[1].translation.equal(domain, original.reverse())) {
        connection.verdict = Verdict::unknown;
        detail("delivered reply does not reconstruct the client tuple");
        return connection;
    }
    if (profile == Profile::tcp_syn) {
        connection.phase = "ack";
        send(client, original, Leg::ack);
        if (!reached(server)) return connection;
        if (!connection.legs[2].translation.equal(domain, backend)) {
            connection.verdict = Verdict::unknown;
            detail("delivered ACK does not reconstruct the server tuple");
            return connection;
        }
    }
    connection.phase = "complete";
    detail(profile == Profile::tcp_syn ? "modeled TCP handshake delivered" :
                                         "modeled UDP request and reply delivered");
    return connection;
}

} // namespace

ConnectionTrace connect(const Model& model, const ConnectionRequest& request, Limits limits) {
    validate_endpoints(model, request.client, request.server);
    ConnectionTrace trace;
    const auto box = singleton(request.packet);
    const auto result = exchange(model, request.client, request.server, {box}, limits, &trace);
    trace.phase = result.phase;
    trace.verdict = result.verdict;
    return trace;
}

Json verify(const Model& model, const Query& query, Limits limits) {
    check_start(model, query.start);
    if (query.target && !model.nodes.contains(*query.target))
        throw std::runtime_error("unknown target node: " + *query.target);
    Evidence evidence;
    ChainIndexes indexes;
    const auto stats = partition(limits, [&](Domain domain) { return selected(domain, query); }, [&](const PacketClass& box) {
        const auto result = execute(model, query.start, box, limits, query.profile, nullptr, nullptr, Leg::initial, {}, &indexes);
        evidence.observe(result.verdict, delivered({box}, query, result), first(box));
    });
    Json report{{"scope", "modeled first-packet IPv4 delivery"}, {"expect", expectation_name(query.expect)},
        {"status", evidence.status(query.expect, stats.exhausted)}, {"analysis", stats_json(stats)},
        {"profile", profile_name(query.profile)}};
    auto replay = [&](const std::optional<Packet>& packet, int expected, const char* label) {
        if (!packet) return;
        const auto box = singleton(*packet);
        auto witnessed = trace_profile(model, {query.start, *packet, query.profile}, limits);
        Result outcome{witnessed.verdict, witnessed.terminal, Translation::fixed(witnessed.final)};
        int actual = outcome.verdict == Verdict::unknown ? -1 : delivered({box}, query, outcome);
        if (!selected({box}, query) || actual != expected)
            throw std::logic_error("symbolic witness failed replay");
        report[label] = to_json(witnessed);
    };
    replay(evidence.delivered, 1, "delivered_example");
    replay(evidence.denied, 0, "denied_example");
    replay(evidence.unknown, -1, "uncertain_example");
    if (report.at("status") == "violated") {
        if (query.expect == Expectation::isolated) report["counterexample"] = report.at("delivered_example");
        else if (evidence.denied) report["counterexample"] = report.at("denied_example");
    }
    return report;
}

Json compare(const Model& before, const Model& after, const Query& query, Limits limits) {
    check_start(before, query.start);
    check_start(after, query.start);
    if (query.target && !before.nodes.contains(*query.target) && !after.nodes.contains(*query.target))
        throw std::runtime_error("unknown target node in both snapshots: " + *query.target);
    Evidence old_evidence, new_evidence;
    ChainIndexes indexes;
    std::map<std::string, Packet> examples;
    Json changes = Json::array();
    auto differences = [&](Domain domain, const Result& left, const Result& right,
                           bool old_reached, bool new_reached) {
        std::vector<std::string> labels;
        if (left.verdict == Verdict::unknown || right.verdict == Verdict::unknown) {
            labels.emplace_back("uncertain");
            return labels;
        }
        if (old_reached != new_reached)
            labels.emplace_back(new_reached ? "newly_reachable" : "newly_unreachable");
        if (!left.translation.equal(domain, right.translation)) labels.emplace_back("nat_changed");
        if (left.verdict != right.verdict) labels.emplace_back("verdict_changed");
        if (left.verdict == Verdict::delivered && right.verdict == Verdict::delivered &&
            left.terminal.node != right.terminal.node) labels.emplace_back("delivery_node_changed");
        return labels;
    };
    const auto stats = partition(limits, [&](Domain domain) { return selected(domain, query); }, [&](const PacketClass& box) {
        const auto left = execute(before, query.start, box, limits, query.profile, nullptr, nullptr, Leg::initial, {}, &indexes);
        const auto right = execute(after, query.start, box, limits, query.profile, nullptr, nullptr, Leg::initial, {}, &indexes);
        const bool old_reached = delivered({box}, query, left);
        const bool new_reached = delivered({box}, query, right);
        const auto labels = differences({box}, left, right, old_reached, new_reached);
        const auto packet = first(box);
        for (const auto& label : labels) examples.try_emplace(label, packet);
        if (!labels.empty())
            changes.push_back({{"original", class_json(box)}, {"labels", labels},
                               {"before", observation(left)}, {"after", observation(right)}});
        old_evidence.observe(left.verdict, old_reached, packet);
        new_evidence.observe(right.verdict, new_reached, packet);
    });
    bool different = std::any_of(examples.begin(), examples.end(),
                                 [](const auto& item) { return item.first != "uncertain"; });
    bool incomplete = stats.exhausted || examples.contains("uncertain");
    const auto old_status = old_evidence.status(query.expect, stats.exhausted);
    const auto new_status = new_evidence.status(query.expect, stats.exhausted);
    Json report{{"scope", "modeled first-packet IPv4 delivery"},
        {"status", different ? "different" : incomplete ? "inconclusive" :
         stats.cells == 0 ? "empty_domain" : "equivalent"},
        {"complete", !incomplete}, {"analysis", stats_json(stats)}, {"profile", profile_name(query.profile)},
        {"property", {{"expect", expectation_name(query.expect)}, {"before", old_status},
                      {"after", new_status},
                      {"regression", old_status == "proven" && new_status == "violated"}}},
        {"changes", std::move(changes)}, {"examples", Json::object()}};
    for (const auto& [label, packet] : examples) {
        const auto old_trace = trace_profile(before, {query.start, packet, query.profile}, limits);
        const auto new_trace = trace_profile(after, {query.start, packet, query.profile}, limits);
        auto outcome = [](const Trace& record) -> Result {
            return {record.verdict, record.terminal, Translation::fixed(record.final)};
        };
        const auto box = singleton(packet);
        const auto left = outcome(old_trace);
        const auto right = outcome(new_trace);
        const auto labels = differences({box}, left, right, delivered({box}, query, left),
                                        delivered({box}, query, right));
        if (!selected({box}, query) || std::find(labels.begin(), labels.end(), label) == labels.end())
            throw std::logic_error("symbolic difference failed replay");
        report["examples"][label] = {{"before", to_json(old_trace)}, {"after", to_json(new_trace)}};
    }
    return report;
}

namespace {

struct PolicyCase {
    Exchange current;
    std::optional<Exchange> before;
    std::vector<std::string_view> changes;
    Verdict verdict;
    bool witness;
};

PolicyCase evaluate_policy(const Model& model, const Model* baseline, const ConnectionPolicy& policy,
                           Domain domain, Limits limits, ChainIndexes* indexes) {
    auto current = exchange(model, policy.client, policy.server, domain, limits, nullptr, indexes);
    PolicyCase result{std::move(current), std::nullopt, {}, Verdict::unknown, false};
    const auto verdict = result.current.verdict;
    const bool delivered = verdict == Verdict::delivered;
    result.verdict = verdict;
    result.witness = delivered;
    if (baseline) {
        result.before = exchange(*baseline, policy.client, policy.server, domain, limits, nullptr, indexes);
        const auto previous = result.before->verdict;
        if (previous == Verdict::unknown || verdict == Verdict::unknown) {
            result.changes.emplace_back("unknown");
        } else {
            if (delivered && previous != Verdict::delivered) result.changes.emplace_back("new_connection");
            if (!delivered && previous == Verdict::delivered) result.changes.emplace_back("lost_connection");
            if (result.before->phase != result.current.phase || previous != verdict)
                result.changes.emplace_back("verdict_changed");
            for (std::size_t i = 0; i < std::min(result.before->count, result.current.count); ++i) {
                if (!result.before->legs[i].translation.equal(domain, result.current.legs[i].translation)) {
                    result.changes.emplace_back("nat_changed");
                    break;
                }
            }
        }
        if (policy.requirement == ConnectionRequirement::no_new_connections) {
            result.witness = delivered && previous != Verdict::unknown && previous != Verdict::delivered;
            const bool could_add = (verdict == Verdict::unknown || delivered) && previous != Verdict::delivered;
            result.verdict = !result.witness && could_add ? Verdict::unknown : Verdict::delivered;
        }
    }
    return result;
}

Json connection_policy(const Model& model, const Model* baseline, const ConnectionPolicy& policy,
                       Limits limits) {
    validate_endpoints(model, policy.client, policy.server);
    if (baseline) validate_endpoints(*baseline, policy.client, policy.server);
    if (policy.profile == Profile::unspecified)
        throw std::runtime_error("connection policy requires an explicit initial profile");
    if (policy.requirement == ConnectionRequirement::no_new_connections && !baseline)
        throw std::runtime_error("no_new_connections requires a baseline model");
    Query selector;
    selector.original = policy.original;
    selector.profile = policy.profile;
    auto selected_packet = [&](Domain domain) {
        return selected(domain, selector) && domain.test(Field::source_port, {1, 65535}) &&
            domain.test(Field::destination_port, {1, 65535}) &&
            (owns_source(model.nodes.at(policy.client), domain) ||
             (baseline && owns_source(baseline->nodes.at(policy.client), domain)));
    };
    ChainIndexes indexes;
    auto evaluate = [&](Domain domain) { return evaluate_policy(model, baseline, policy, domain, limits, &indexes); };
    Evidence evidence;
    Json changes = Json::array();
    std::map<std::string_view, Packet> samples;
    const auto stats = partition(limits, selected_packet, [&](const PacketClass& box) {
        const auto test = evaluate({box});
        const auto packet = first(box);
        evidence.observe(test.verdict, test.witness, packet);
        if (!test.changes.empty()) {
            changes.push_back({{"original", class_json(box)}, {"labels", test.changes},
                {"before_phase", test.before->phase}, {"after_phase", test.current.phase}});
            for (const auto label : test.changes) samples.try_emplace(label, packet);
        }
    });
    const auto expect = policy.requirement == ConnectionRequirement::reachable ? Expectation::reachable :
        policy.requirement == ConnectionRequirement::always_reachable ? Expectation::always_delivered :
        Expectation::isolated;
    const auto status = evidence.status(expect, stats.exhausted);
    Json report{{"id", policy.id}, {"client", policy.client}, {"server", policy.server},
                {"profile", profile_name(policy.profile)}, {"status", status == "proven" ? "satisfied" :
                 status == "violated" ? "violated" : "unknown"}, {"analysis", stats_json(stats)}};
    if (status == "empty_domain") report["reason"] = "empty_domain";
    auto replay = [&](Packet packet, const PolicyCase& expected) {
        const ConnectionRequest request{policy.client, policy.server, packet};
        auto matches_replay = [&](const ConnectionTrace& trace, const Exchange& symbolic) {
            if (trace.verdict != symbolic.verdict || trace.phase != symbolic.phase ||
                trace.packets.size() != symbolic.count) return false;
            for (std::size_t i = 0; i < symbolic.count; ++i) {
                const auto& actual = trace.packets[i];
                const auto& predicted = symbolic.legs[i];
                if (actual.verdict != predicted.verdict || actual.terminal != predicted.terminal ||
                    actual.final != predicted.translation.apply(packet)) return false;
            }
            return true;
        };
        const auto current = connect(model, request, limits);
        if (!matches_replay(current, expected.current))
            throw std::logic_error("connection witness failed candidate replay");
        Json example{{"request", {{"client", policy.client}, {"server", policy.server},
                                 {"packet", to_json(packet)}}}, {"candidate", to_json(current)}};
        if (baseline) {
            const auto before = connect(*baseline, request, limits);
            if (!matches_replay(before, *expected.before))
                throw std::logic_error("connection witness failed baseline replay");
            example["baseline"] = to_json(before);
        }
        return example;
    };
    auto checked_example = [&](Packet packet, int outcome) {
        const auto box = singleton(packet);
        const auto test = evaluate({box});
        const int actual = test.verdict == Verdict::unknown ? -1 : test.witness;
        if (!selected_packet({box}) || actual != outcome)
            throw std::logic_error("connection witness failed policy replay");
        return replay(packet, test);
    };
    if (status == "violated") {
        const auto sample = expect == Expectation::isolated ? evidence.delivered : evidence.denied;
        if (sample) report["counterexample"] = checked_example(*sample, expect == Expectation::isolated);
    }
    if (status == "proven" && expect == Expectation::reachable && evidence.delivered)
        report["example"] = checked_example(*evidence.delivered, 1);
    if (evidence.unknown) report["unknown_example"] = checked_example(*evidence.unknown, -1);
    if (baseline) {
        report["comparison"] = {{"complete", !stats.exhausted && !samples.contains("unknown")},
                                {"changes", std::move(changes)}, {"examples", Json::object()}};
        for (const auto& [label, sample] : samples) {
            const auto box = singleton(sample);
            const auto test = evaluate({box});
            if (!selected_packet({box}) || std::find(test.changes.begin(), test.changes.end(), label) ==
                test.changes.end()) throw std::logic_error("connection difference failed replay");
            report["comparison"]["examples"][std::string(label)] = replay(sample, test);
        }
    }
    return report;
}

} // namespace

Json check_connections(const Model& model, const std::vector<ConnectionPolicy>& policies,
                       const Model* baseline, Limits limits) {
    Json results = Json::array();
    bool violated = false, unknown = policies.empty();
    for (const auto& policy : policies) {
        auto item = connection_policy(model, baseline, policy, limits);
        violated |= item.at("status") == "violated";
        unknown |= item.at("status") == "unknown";
        results.push_back(std::move(item));
    }
    return {{"schema", 1}, {"scope", "modeled connection exchanges"},
            {"status", violated ? "violated" : unknown ? "unknown" : "satisfied"},
            {"policies", std::move(results)}};
}

Json to_json(Packet packet) {
    return {{"src", format_ipv4(packet.source)}, {"dst", format_ipv4(packet.destination)},
        {"sport", packet.source_port}, {"dport", packet.destination_port}, {"protocol", packet.protocol}};
}

Json to_json(const Trace& trace) {
    Json events = Json::array();
    for (const auto& event : trace.events) {
        Json item{{"node", event.node}, {"stage", event.stage}, {"detail", event.detail},
                  {"header", to_json(event.header)}};
        if (event.origin) item["origin"] = origin_json(*event.origin);
        events.push_back(std::move(item));
    }
    return {{"start", location_json(trace.start)}, {"original", to_json(trace.original)},
            {"final", to_json(trace.final)}, {"terminal", location_json(trace.terminal)},
            {"verdict", verdict_name(trace.verdict)}, {"profile", profile_name(trace.profile)},
            {"events", std::move(events)}};
}

Json to_json(const ConnectionTrace& connection) {
    Json packets = Json::array();
    const std::array phases{"initial", "reply", "ack"};
    for (const auto& packet : connection.packets) {
        auto item = to_json(packet);
        const std::size_t leg = packets.size();
        const std::array tcp{"tcp_syn", "tcp_syn_ack", "tcp_ack"};
        const std::array udp{"udp_request", "udp_reply"};
        item.erase("profile");
        item["leg"] = phases.at(leg);
        item["profile"] = packet.original.protocol == 6 ? tcp.at(leg) : udp.at(leg);
        packets.push_back(std::move(item));
    }
    return {{"scope", "modeled exchange with cooperating endpoints and collision-free conntrack"},
            {"verdict", verdict_name(connection.verdict)}, {"phase", connection.phase},
            {"detail", connection.detail}, {"packets", std::move(packets)},
            {"assumptions", {"valid unfragmented transport packets", "fresh flow and no NAT tuple collisions",
                             "endpoint emits the canonical next packet after local delivery"}}};
}

std::string explain(const Trace& trace) {
    std::ostringstream output;
    using input::terminal_text;
    output << verdict_name(trace.verdict) << " at " << terminal_text(trace.terminal.node) << "/"
           << terminal_text(trace.terminal.interface) << "\nOriginal " << to_json(trace.original).dump()
           << "\nFinal    " << to_json(trace.final).dump() << '\n';
    if (trace.profile != Profile::unspecified) output << "Profile  " << profile_name(trace.profile) << '\n';
    for (const auto& event : trace.events) {
        output << terminal_text(event.node) << " " << terminal_text(event.stage) << "  " << terminal_text(event.detail);
        if (event.origin) {
            const auto& source = *event.origin;
            output << " [" << terminal_text(source.file);
            if (source.line) output << ":" << source.line;
            output << " " << terminal_text(source.section) << "] " << terminal_text(source.text);
        }
        output << '\n';
    }
    return output.str();
}

} // namespace netproof
