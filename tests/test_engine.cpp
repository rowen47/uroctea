#include "netproof/netproof.hpp"

#include <chrono>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string_view>

using namespace netproof;

namespace {

void check(bool condition, std::string_view message) {
    if (!condition) throw std::runtime_error(std::string(message));
}

template<class Work>
void invalid(Work work) {
    try {
        work();
    } catch (const std::runtime_error&) {
        return;
    }
    throw std::runtime_error("expected validation error");
}

const Location ingress{"edge", "wan"};
constexpr IPv4 vip = 0xc633640a;
constexpr IPv4 backend = 0xac120002;
constexpr IPv4 source = 0xc0000200;

Rule action(Action value, std::string target = {}) {
    Rule result;
    result.action = value;
    result.target = std::move(target);
    return result;
}

Chain base(Action policy, std::vector<Rule> rules = {}) {
    return {policy, {"test", "base", "", 1}, std::move(rules)};
}

Model topology() {
    Model model;
    auto& edge = model.nodes["edge"];
    edge.forwarding = true;
    edge.interfaces["wan"] = {{{vip, 24}}, {}};
    edge.interfaces["lan"] = {{}, Location{"service", "eth0"}};
    edge.routes = {{{0, 0}, "wan", {}}, {{backend, 24}, "lan", {}}};
    auto& service = model.nodes["service"];
    service.interfaces["eth0"] = {{{backend, 24}}, Location{"edge", "lan"}};
    return model;
}

Test equal(Field field, unsigned value) { return {field, {value, value}}; }

Rule translate(Port low, Port high, Port target) {
    auto rule = action(Action::dnat);
    rule.predicate.headers = {equal(Field::destination, vip), equal(Field::protocol, 6),
                              {Field::destination_port, {low, high}}};
    rule.address = backend;
    rule.port = target;
    return rule;
}

void edge_cases() {
    check(parse_prefix("192.0.2.129/24").range().first == source, "canonical prefix");
    check(parse_prefix("0.0.0.0/0").range().last == 0xffffffffu, "maximum IPv4");
    check(format_ipv4(parse_ipv4("255.255.255.255")) == "255.255.255.255", "IPv4 round trip");
    invalid([] { parse_prefix("1.2.3.4/33"); });
    invalid([] { parse_ipv4("1.2.03.4"); });
    invalid([] { parse_ipv4(std::string("1.2.3.4\0", 8)); });

    auto model = topology();
    auto& edge = model.nodes.at("edge");
    auto& filter = edge.tables["filter"].chains;
    auto& nat = edge.tables["nat"].chains;

    nat["PREROUTING"] = base(Action::accept, {action(Action::jump, "publish"), translate(80, 80, 90)});
    nat["publish"].rules = {translate(80, 80, 91)};
    filter["FORWARD"] = base(Action::drop, {action(Action::jump, "first"), action(Action::accept)});
    filter["first"].rules = {action(Action::go_to, "tail"), action(Action::reject)};
    filter["tail"].rules = {action(Action::return_)};
    const Packet packet{source, vip, 1000, 80, 6};
    auto result = trace(model, ingress, packet);
    check(result.verdict == Verdict::delivered && result.terminal.node == "service",
          "goto returns to most recent jump caller and longest prefix wins");
    check(result.original.destination == vip && result.final.destination == backend &&
          result.final.destination_port == 91, "first DNAT terminates whole NAT hook");
    auto address_only = translate(80, 80, 91);
    address_only.port.reset();
    nat["publish"].rules = {address_only};
    check(trace(model, ingress, packet).final.destination_port == 80, "address-only DNAT preserves port");
    filter["tail"].rules = {action(Action::jump, "first")};
    check(trace(model, ingress, packet).verdict == Verdict::loop, "chain loop");
    check(trace(model, ingress, packet, {.chain_depth = 1}).verdict == Verdict::unknown, "chain depth");
    filter["tail"].rules = {action(Action::reject)};
    check(trace(model, ingress, packet).verdict == Verdict::reject, "reject verdict");
    check(trace(model, ingress, packet, {.steps = 0}).verdict == Verdict::unknown, "step budget");
    filter["FORWARD"] = base(Action::drop);
    check(trace(model, ingress, {source, 0xffffffff, 0, 0, 1}).verdict == Verdict::drop,
          "default forwarding policy");
    invalid([&] { trace(model, ingress, {source, vip, 0, 1, 1}); });
    filter["FORWARD"] = base(Action::accept);
    edge.routes.clear();
    check(trace(model, ingress, packet).verdict == Verdict::no_route, "missing route");
    edge.forwarding = false;
    check(trace(model, ingress, packet).verdict == Verdict::forwarding_disabled, "forwarding off");
    auto query = Query{ingress, {equal(Field::protocol, 1), equal(Field::destination_port, 80)},
                       {}, {}, Expectation::isolated};
    check(verify(model, query).at("status") == "empty_domain", "portless protocols have no port matches");
    check(verify(model, query, {.probes = 0}).at("status") == "inconclusive", "symbolic budget");
    check(compare(model, model, query, {.probes = 0}).at("status") == "inconclusive", "diff budget");

    auto other = topology();
    auto unchanged = other;
    // DNAT to an identical tuple is observationally equivalent on this query.
    auto identity = translate(80, 80, 80);
    identity.address = vip;
    other.nodes.at("edge").tables["nat"].chains["PREROUTING"] = base(Action::accept, {identity});
    query.original = {equal(Field::protocol, 6), equal(Field::destination, vip),
                      equal(Field::destination_port, 80)};
    check(compare(unchanged, other, query).at("status") == "equivalent", "identity versus constant");
    identity.port = 81;
    other.nodes.at("edge").tables["nat"].chains["PREROUTING"].rules = {identity};
    check(compare(unchanged, other, query).at("examples").contains("nat_changed"), "port-only NAT diff");

    // A later hop changes the tuple. Revisiting an ingress with a different tuple can terminate.
    auto revisit = topology();
    auto& first_node = revisit.nodes.at("edge");
    auto& second_node = revisit.nodes.at("service");
    constexpr IPv4 outside = 0xcb007102;
    first_node.routes = {{{outside, 32}, "lan", {}}};
    second_node.forwarding = true;
    second_node.routes = {{{vip, 32}, "eth0", {}}};
    auto back = translate(80, 80, 80);
    back.predicate.headers = {equal(Field::destination, outside)};
    back.address = vip;
    second_node.tables["nat"].chains["PREROUTING"] = base(Action::accept, {back});
    check(trace(revisit, {"edge", "lan"}, {source, outside, 1000, 80, 6}).verdict == Verdict::delivered,
          "changed headers permit a productive revisit");
}

struct Case {
    Port low, high, limit, target;
    unsigned allowed_sources;
    bool reverse, uncertain, reject;
};

Model build_case(Case spec) {
    auto model = topology();
    auto& edge = model.nodes.at("edge");
    edge.tables["nat"].chains["PREROUTING"] = base(Action::accept,
        {translate(spec.low, spec.high, spec.target)});
    auto allow = action(Action::accept);
    allow.predicate.headers = {{Field::source, {source, source + spec.allowed_sources - 1}},
                              equal(Field::destination_port, spec.target)};
    auto block = action(spec.reject ? Action::reject : Action::drop);
    block.predicate.headers = {{Field::destination_port, {0, spec.limit}}};
    auto unknown = action(Action::unknown);
    unknown.uncertainty = "opaque match";
    unknown.predicate.headers = {equal(Field::source, source + 3)};
    auto& filter = edge.tables["filter"].chains;
    filter["INPUT"] = base(Action::drop);
    filter["FORWARD"] = base(Action::drop, {action(Action::jump, "policy")});
    auto& policy = filter["policy"].rules;
    if (spec.uncertain) policy.push_back(unknown);
    if (spec.reverse) policy.insert(policy.end(), {block, allow});
    else policy.insert(policy.end(), {allow, block});
    return model;
}

// Independent oracle for this family. It uses arithmetic predicates over enumerated
// values and does not call the rule, routing, parsing or symbolic code.
Verdict oracle(Case spec, unsigned address, unsigned port, Protocol protocol) {
    if (protocol != 6 || port < spec.low || port > spec.high) return Verdict::drop;
    if (spec.uncertain && address == 3) return Verdict::unknown;
    const bool rejected = spec.target <= spec.limit;
    const auto blocked = spec.reject ? Verdict::reject : Verdict::drop;
    if (spec.reverse && rejected) return blocked;
    if (address < spec.allowed_sources) return Verdict::delivered;
    return rejected ? blocked : Verdict::drop;
}

std::vector<std::string> labels_at(const Json& report, IPv4 address, Port port) {
    for (const auto& change : report.at("changes")) {
        const auto& domain = change.at("original");
        const auto& sources = domain.at("src");
        const auto& ports = domain.at("dport");
        if (address >= parse_ipv4(sources.at(0)) && address <= parse_ipv4(sources.at(1)) &&
            port >= ports.at(0).get<Port>() && port <= ports.at(1).get<Port>())
            return change.at("labels").get<std::vector<std::string>>();
    }
    return {};
}

void reduced_domains() {
    std::mt19937 rng(69351);
    unsigned concrete_count = 0, symbolic_count = 0, diff_count = 0;
    for (unsigned iteration = 0; iteration < 160; ++iteration) {
        const auto low = static_cast<Port>(rng() % 8);
        const auto high = static_cast<Port>(low + rng() % (8 - low));
        const Case spec{low, high, static_cast<Port>(rng() % 8), static_cast<Port>(rng() % 8),
            static_cast<unsigned>(1 + rng() % 4), bool(rng() % 2), bool(rng() % 2), bool(rng() % 2)};
        const auto model = build_case(spec);
        Case replacement = spec;
        replacement.reverse = !spec.reverse;
        replacement.target = static_cast<Port>((spec.target + 1) % 8);
        const auto changed = build_case(replacement);
        const Query diff_query{ingress, {{Field::source, {source, source + 3}},
            equal(Field::destination, vip), equal(Field::protocol, 6), equal(Field::source_port, 999),
            {Field::destination_port, {0, 7}}}, "service", {}};
        const auto diff = compare(model, changed, diff_query);
        for (unsigned address = 0; address < 4; ++address) {
            for (Port port = 0; port < 8; ++port) {
                const auto before = oracle(spec, address, port, 6);
                const auto after = oracle(replacement, address, port, 6);
                std::vector<std::string> expected;
                if (before == Verdict::unknown || after == Verdict::unknown) {
                    expected.emplace_back("uncertain");
                } else {
                    if (before != Verdict::delivered && after == Verdict::delivered)
                        expected.emplace_back("newly_reachable");
                    if (before == Verdict::delivered && after != Verdict::delivered)
                        expected.emplace_back("newly_unreachable");
                    if (port >= spec.low && port <= spec.high) expected.emplace_back("nat_changed");
                    if (before != after) expected.emplace_back("verdict_changed");
                }
                check(labels_at(diff, source + address, port) == expected,
                      "symbolic diff classes versus exhaustive oracle");
                ++diff_count;
            }
        }
        for (Protocol proto : {Protocol{6}, Protocol{17}}) {
            unsigned allowed = 0, denied = 0, unknown = 0;
            for (unsigned address = 0; address < 4; ++address) {
                for (Port port = 0; port < 8; ++port) {
                    auto expected = oracle(spec, address, port, proto);
                    const auto result = trace(model, ingress, {source + address, vip, 999, port, proto});
                    check(result.verdict == expected, "concrete versus independent arithmetic oracle");
                    const bool rewritten = proto == 6 && port >= spec.low && port <= spec.high;
                    check(result.final.destination == (rewritten ? backend : vip) &&
                          result.final.destination_port == (rewritten ? spec.target : port),
                          "concrete translated tuple versus independent oracle");
                    ++concrete_count;
                    if (expected == Verdict::delivered) ++allowed;
                    else if (expected == Verdict::unknown) ++unknown;
                    else ++denied;

                    const Query point{ingress, {equal(Field::source, source + address),
                        equal(Field::destination, vip), equal(Field::protocol, proto),
                        equal(Field::destination_port, port)}, "service", {}, Expectation::isolated};
                    auto exact = verify(model, point);
                    check(exact.at("status") == (expected == Verdict::delivered ? "violated" :
                          expected == Verdict::unknown ? "inconclusive" : "proven"),
                          "symbolic singleton versus exhaustive oracle");
                    ++symbolic_count;
                }
            }
            Query domain{ingress, {{Field::source, {source, source + 3}}, equal(Field::destination, vip),
                equal(Field::protocol, proto), {Field::destination_port, {0, 7}}}, "service", {}};
            for (auto [expect, status] : {
                std::pair{Expectation::reachable, allowed ? "proven" : unknown ? "inconclusive" : "violated"},
                std::pair{Expectation::isolated, allowed ? "violated" : unknown ? "inconclusive" : "proven"},
                std::pair{Expectation::always_delivered, denied ? "violated" : unknown ? "inconclusive" : "proven"}}) {
                domain.expect = expect;
                auto report = verify(model, domain);
                check(report.at("status") == status, "symbolic interval class versus exhaustive oracle");
                check(report.contains("delivered_example") == bool(allowed) &&
                      report.contains("denied_example") == bool(denied) &&
                      report.contains("uncertain_example") == bool(unknown), "example coverage");
                if (iteration % 20 == 0) check(report == verify(model, domain), "deterministic report");
                ++symbolic_count;
            }
        }
    }
    std::cout << concrete_count << " concrete oracle comparisons, " << symbolic_count
              << " symbolic domain checks, " << diff_count << " diff class checks (seed 69351)\n";
}

void stateful_domains() {
    const auto model = load_model("fixtures/stateful/restricted.json");
    const auto revised = load_model("fixtures/stateful/snat-revised.json");
    const auto exposed = load_model("fixtures/stateful/exposed.json");
    constexpr IPv4 client = 0xc0000214, network = 0xc0000200, public_ip = 0xc0000201;
    constexpr IPv4 private_ip = 0xac130002, translated_source = 0x0a000001;
    std::mt19937 random(58220);
    unsigned compared = 0;
    const std::array<IPv4, 6> sources{client, network + 126, network + 127, network + 128,
                                     network + 129, network - 1};
    auto expected = [&](Packet packet, bool unrestricted) {
        return packet.destination == public_ip && packet.destination_port == 15432 &&
            (unrestricted || (packet.source >= network && packet.source < network + 128));
    };
    for (auto address : sources) {
        for (Port sport : {41499, 41500, 41501}) {
            for (Port dport : {15431, 15432, 15433}) {
                for (IPv4 destination : {public_ip, private_ip}) {
                    Packet packet{address, destination, sport, dport, 6};
                    const auto allowed = expected(packet, false);
                    const auto observed = trace_profile(model, {ingress, packet, Profile::tcp_syn});
                    check((observed.verdict == Verdict::delivered) == allowed, "stateful oracle verdict");
                    check(observed.verdict != Verdict::unknown, "initial TCP state must be determinate");
                    if (allowed) {
                        const Port port = address == client && sport == 41500 ? 40000 : sport;
                        check(observed.final == Packet{translated_source, private_ip, port, 5432, 6},
                              "combined address and port translation versus oracle");
                    }
                    Query point{ingress, {equal(Field::source, address), equal(Field::destination, destination),
                        equal(Field::source_port, sport), equal(Field::destination_port, dport)}, "db", {},
                        Expectation::isolated, Profile::tcp_syn};
                    check(verify(model, point).at("status") == (allowed ? "violated" : "proven"),
                          "stateful symbolic singleton versus concrete oracle");
                    ++compared;
                }
            }
        }
    }
    for (unsigned trial = 0; trial < 80; ++trial) {
        const auto lower = network + static_cast<IPv4>(random() % 160);
        const auto upper = lower + static_cast<IPv4>(random() % 9);
        const auto low_port = 15428u + static_cast<unsigned>(random() % 9);
        const auto high_port = low_port + static_cast<unsigned>(random() % 8);
        Query rectangle{ingress, {{Field::source, {lower, upper}}, equal(Field::destination, public_ip),
            {Field::destination_port, {low_port, high_port}}}, "db", {}, Expectation::isolated, Profile::tcp_syn};
        bool reach = false, changed = false;
        for (auto address = lower; address <= upper; ++address) {
            for (auto port = low_port; port <= high_port; ++port) {
                const Packet sample{address, public_ip, 41500, static_cast<Port>(port), 6};
                reach |= expected(sample, false);
                changed |= expected(sample, true) != expected(sample, false);
            }
        }
        check(verify(model, rectangle).at("status") == (reach ? "violated" : "proven"),
              "stateful symbolic rectangle versus exhaustive oracle");
        const auto result = compare(model, exposed, rectangle);
        check(result.at("status") == (changed ? "different" : "equivalent"),
              "stateful semantic diff versus exhaustive oracle");
        ++compared;
    }
    const auto tcpreq = load_connection_request("fixtures/stateful/tcp.json");
    const auto tcp = connect(model, tcpreq);
    check(tcp.phase == "complete" && tcp.packets.size() == 3 && tcp.verdict == Verdict::delivered,
          "clean TCP handshake");
    check(tcp.packets[1].final == Packet{public_ip, client, 15432, 41500, 6}, "reverse DNAT and SNAT");
    check(tcp.packets[0].final == tcp.packets[2].final, "ACK reuses forward NAT tuple");
    const auto udp = connect(model, load_connection_request("fixtures/stateful/udp.json"));
    check(udp.phase == "complete" && udp.packets.size() == 2 && udp.verdict == Verdict::delivered,
          "UDP request and reply with port-preserving SNAT");
    const auto changed = connect(revised, tcpreq);
    check(changed.verdict == Verdict::delivered && changed.packets[0].final.source_port == 40001 &&
          changed.packets[1].final == tcp.packets[1].final, "fixed source port change and reverse restoration");
    auto ack_blocked = model;
    auto drop_ack = action(Action::drop);
    auto& connection = drop_ack.predicate.connection.emplace();
    connection.states = static_cast<unsigned>(ConnectionState::established);
    connection.direction = Direction::original;
    connection.original = {equal(Field::destination, public_ip), equal(Field::destination_port, 15432)};
    auto& forward = ack_blocked.nodes.at("edge").tables.at("filter").chains.at("FORWARD").rules;
    forward.insert(forward.begin(), drop_ack);
    const auto ack = connect(ack_blocked, tcpreq);
    check(ack.phase == "ack" && ack.verdict == Verdict::drop && ack.packets.size() == 3 &&
          ack.packets[1].verdict == Verdict::delivered, "reply delivery does not imply successful final ACK");
    auto route_failure = model;
    route_failure.nodes.at("db").routes.clear();
    const auto failed = connect(route_failure, tcpreq);
    check(failed.phase == "reply" && failed.verdict == Verdict::no_route && failed.packets.size() == 2,
          "initial delivery does not imply a reply route");
    auto asymmetric = model;
    auto& db = asymmetric.nodes.at("db");
    db.interfaces["alternate"] = {{}, Location{"other", "to-db"}};
    db.routes = {{{0, 0}, "alternate", {}}};
    asymmetric.nodes["other"].interfaces["to-db"] = {{}, Location{"db", "alternate"}};
    check(connect(asymmetric, tcpreq).verdict == Verdict::unknown, "unseen asymmetric node has no binding");
    std::cout << compared << " stateful exhaustive/seeded oracle checks (seed 58220)\n";
}

void indexed_rules() {
    auto model = topology();
    auto& rules = model.nodes.at("edge").tables["nat"].chains["PREROUTING"];
    rules = base(Action::accept);
    for (Port i = 0; i < 80; ++i) rules.rules.push_back(translate(i * 3 + 1, i * 3 + 2, 80));
    unsigned checked = 0;
    for (bool ordered : {true, false}) {
        if (!ordered) std::swap(rules.rules.front(), rules.rules.back());
        for (std::size_t budget : {20, 200}) {
            for (Port port = 0; port < 242; ++port) {
                const Packet packet{source, vip, 49152, port, 6};
                const Query query{ingress, {equal(Field::destination, vip), equal(Field::protocol, 6),
                    equal(Field::destination_port, port)}, "service", {}, Expectation::isolated};
                const Limits limits{.steps = budget};
                const auto actual = trace(model, ingress, packet, limits);
                const auto expected = actual.verdict == Verdict::unknown ? "inconclusive" :
                    actual.terminal.node == "service" ? "violated" : "proven";
                check(verify(model, query, limits).at("status") == expected,
                      "indexed and linear rule scans preserve port boundaries and step budgets");
                if (budget == 200)
                    check((actual.terminal.node == "service") == (port % 3 != 0 && port < 240),
                          "ordered port interval arithmetic oracle");
                ++checked;
            }
        }
    }
    std::cout << checked << " ordered rule index and budget checks\n";
}

void host_output_domains() {
    constexpr IPv4 loop = 0x7f000001;
    constexpr IPv4 lan = 0xac120001;
    auto model = topology();
    auto& host = model.nodes.at("edge");
    host.interfaces["lo"].addresses = {{loop, 8}};
    host.interfaces["lan"].addresses = {{lan, 24}};
    host.interfaces["lan"].route_localnet = true;
    host.local_output_loopback = "lo";
    host.local_fib = std::vector<Prefix>{{loop, 8}, {lan, 32}, {vip, 32}};
    model.nodes.at("service").routes = {{{lan, 24}, "eth0", {}}};
    auto publish = action(Action::dnat);
    publish.address = backend;
    publish.port = 9000;
    publish.predicate.headers = {equal(Field::destination, loop), equal(Field::destination_port, 8000)};
    auto snat = action(Action::snat);
    snat.address = lan;
    host.tables["nat"].chains["OUTPUT"] = base(Action::accept, {publish});
    host.tables["nat"].chains["POSTROUTING"] = base(Action::accept, {snat});

    ConnectionPolicy policy{"loopback", "edge", "service", Profile::udp_first,
        {equal(Field::source, loop), equal(Field::destination, loop),
         {Field::source_port, {1000, 1003}}, {Field::destination_port, {7999, 8001}}},
        ConnectionRequirement::reachable};
    auto report = [&](ConnectionRequirement required) {
        policy.requirement = required;
        return check_connections(model, {policy}).at("policies").at(0).at("status");
    };
    for (Port source_port = 1000; source_port <= 1003; ++source_port) {
        for (Port dest_port = 7999; dest_port <= 8001; ++dest_port) {
            const auto trace = connect(model, {"edge", "service", {loop, loop, source_port, dest_port, 17}});
            check(trace.verdict == (dest_port == 8000 ? Verdict::delivered : Verdict::unknown),
                  "only the captured UDP publication is supported");
            if (dest_port == 8000) {
                check(trace.packets[0].final == Packet{lan, backend, source_port, 9000, 17},
                      "host output must preserve the selected source port and reach the translated destination");
                check(trace.packets[1].final == Packet{loop, loop, 8000, source_port, 17},
                      "bound reply must reconstruct the socket tuple");
            }
        }
    }
    check(report(ConnectionRequirement::reachable) == "satisfied", "symbolic OUTPUT witness must replay");
    check(report(ConnectionRequirement::always_reachable) == "unknown", "recirculation remains unverified");
    host.interfaces["lan"].route_localnet.reset();
    check(report(ConnectionRequirement::reachable) == "unknown", "uncaptured route_localnet cannot prove reachability");
    host.interfaces["lan"].route_localnet = false;
    policy.original.back() = equal(Field::destination_port, 8000);
    check(report(ConnectionRequirement::reachable) == "violated", "disabled route_localnet blocks the publication");
}

void benchmark() {
    for (unsigned count : {100, 1000, 10000}) {
        auto model = topology();
        auto& nat = model.nodes.at("edge").tables["nat"].chains["PREROUTING"];
        nat = base(Action::accept);
        for (unsigned i = 0; i < count; ++i) {
            auto port = static_cast<Port>(i * 2 + 1);
            nat.rules.push_back(translate(port, port, 80));
        }
        Query query{ingress, {equal(Field::destination, vip), equal(Field::protocol, 6)},
                    "service", {}, Expectation::isolated};
        constexpr unsigned repeats = 3;
        std::array<double, repeats> samples{};
        Json report;
        for (auto& sample : samples) {
            const auto start = std::chrono::steady_clock::now();
            report = verify(model, query, {.steps = 15000, .probes = 45000});
            const auto duration = std::chrono::steady_clock::now() - start;
            sample = std::chrono::duration<double, std::milli>(duration).count();
        }
        std::sort(samples.begin(), samples.end());
        check(report.at("status") == "violated" && !report.at("analysis").at("probe_budget_exhausted"),
              "benchmark must complete");
        std::cout << count << " DNAT rules: median " << samples[repeats / 2] << " ms, "
                  << report.at("analysis").dump() << '\n';
    }
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--benchmark") benchmark();
        else {
            edge_cases();
            reduced_domains();
            stateful_domains();
            indexed_rules();
            host_output_domains();
        }
    } catch (const std::exception& error) {
        std::cerr << "test_engine: " << error.what() << '\n';
        return 1;
    }
}
