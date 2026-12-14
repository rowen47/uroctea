#include "input.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <stdexcept>

namespace netproof {
namespace {

using input::require;

std::vector<std::string> tokenize(const std::string& line) {
    std::vector<std::string> tokens;
    std::string word;
    char quote = 0;
    bool started = false;
    for (std::size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (c == '\\' && quote != '\'') {
            require(++i < line.size(), "unterminated escape");
            word += line[i];
        } else if (quote) {
            if (c == quote) quote = 0;
            else word += c;
        } else if (c == '\'' || c == '"') {
            quote = c;
        } else if (std::isspace(static_cast<unsigned char>(c))) {
            if (started) tokens.push_back(std::move(word));
            word.clear();
            started = false;
            continue;
        } else {
            word += c;
        }
        started = true;
    }
    require(!quote, "unterminated quote");
    if (started) tokens.push_back(std::move(word));
    return tokens;
}

bool counters(std::string_view text) {
    if (text.size() < 5 || text.front() != '[' || text.back() != ']') return false;
    text.remove_prefix(1);
    text.remove_suffix(1);
    auto colon = text.find(':');
    auto digits = [](std::string_view value) {
        return !value.empty() && std::all_of(value.begin(), value.end(), [](char c) {
            return c >= '0' && c <= '9';
        });
    };
    return colon != text.npos && digits(text.substr(0, colon)) && digits(text.substr(colon + 1));
}

Action parse_policy(const std::string& value) {
    if (value == "ACCEPT") return Action::accept;
    if (value == "DROP") return Action::drop;
    throw std::runtime_error("invalid chain policy: " + value);
}

unsigned connection_states(std::string_view list) {
    unsigned mask = 0;
    while (true) {
        const auto comma = list.find(',');
        const auto item = list.substr(0, comma);
        if (item == "NEW") mask |= static_cast<unsigned>(ConnectionState::new_);
        else if (item == "ESTABLISHED") mask |= static_cast<unsigned>(ConnectionState::established);
        else if (item == "RELATED") mask |= static_cast<unsigned>(ConnectionState::related);
        else if (item == "INVALID") mask |= static_cast<unsigned>(ConnectionState::invalid);
        else return 0;
        if (comma == list.npos) return mask;
        list.remove_prefix(comma + 1);
    }
}

Rule parse_rule(const std::vector<std::string>& words, std::size_t start, Origin origin) {
    Rule rule;
    rule.origin = std::move(origin);
    rule.action = Action::next;
    std::optional<Protocol> transport;
    std::vector<Protocol> modules;
    bool port_match = false, invert = false, has_target = false, rejected_with = false;
    bool has_translation = false;
    auto unknown = [&](std::string reason) {
        if (rule.uncertainty.empty()) rule.uncertainty = std::move(reason);
    };

    bool addrtype = false;
    for (std::size_t i = start; i < words.size(); ++i) {
        const auto& opt = words[i];
        auto arg = [&]() -> const std::string& {
            require(++i < words.size(), "missing argument for " + opt);
            return words[i];
        };
        if (opt == "!") {
            require(!invert, "duplicate negation");
            invert = true;
            continue;
        }
        if (opt == "-s" || opt == "--source" || opt == "-d" || opt == "--destination") {
            Field field = opt == "-s" || opt == "--source" ? Field::source : Field::destination;
            const auto& value = arg();
            if (value.find(',') != std::string::npos) unknown("address list");
            else rule.predicate.headers.push_back({field, parse_prefix(value).range(), invert});
        } else if (opt == "-p" || opt == "--protocol") {
            const auto& value = arg();
            if (value == "all" || value == "0") {
                if (invert) unknown("negated all-protocol match");
            } else if (value == "tcp" || value == "udp" || value == "icmp" ||
                (!value.empty() && value.find_first_not_of("0123456789") == std::string::npos)) {
                auto proto = input::protocol(value);
                if (proto == 0) unknown("noncanonical all-protocol match");
                else rule.predicate.headers.push_back({Field::protocol, {proto, proto}, invert});
                if (!invert && (proto == 6 || proto == 17)) transport = proto;
            } else {
                unknown("protocol name " + value);
            }
        } else if (opt == "--sport" || opt == "--dport" || opt == "--source-port" ||
                   opt == "--destination-port") {
            const auto& value = arg();
            Field field = opt == "--sport" || opt == "--source-port" ?
                Field::source_port : Field::destination_port;
            if (value.find_first_not_of("0123456789:") != std::string::npos ||
                value.starts_with(':') || value.ends_with(':')) {
                unknown("unsupported port expression " + value);
            } else {
                rule.predicate.headers.push_back({field, input::ports(value), invert});
                port_match = true;
            }
        } else if (opt == "-i" || opt == "-o" || opt == "--in-interface" || opt == "--out-interface") {
            bool incoming = opt == "-i" || opt == "--in-interface";
            auto& name = incoming ? rule.predicate.ingress : rule.predicate.egress;
            require(!name, "duplicate interface match");
            name = arg();
            require(!name->empty(), "empty interface match");
            (incoming ? rule.predicate.invert_ingress : rule.predicate.invert_egress) = invert;
            if (name->find('+') != std::string::npos) {
                unknown("interface wildcard " + *name);
                name.reset();
            }
        } else if (opt == "-m" || opt == "--match") {
            require(!invert, "unexpected negation on module");
            const auto& module = arg();
            if (module == "tcp" || module == "udp") modules.push_back(input::protocol(module));
            else if (module == "addrtype") addrtype = true;
            else if (module == "conntrack") {
                require(!rule.predicate.connection, "duplicate conntrack module");
                rule.predicate.connection.emplace();
            }
            else if (module != "comment") {
                unknown("unsupported match module " + module);
                break;
            }
        } else if (opt == "--src-type" || opt == "--dst-type") {
            const auto& value = arg();
            auto& match = opt == "--src-type" ? rule.predicate.local_source : rule.predicate.local_destination;
            if (!addrtype || match || value != "LOCAL") {
                unknown("unsupported address type selector");
                break;
            }
            match = !invert;
        } else if (opt == "--ctstate" || opt == "--ctdir" || opt == "--ctorigdst" ||
                   opt == "--ctorigdstport") {
            require(rule.predicate.connection.has_value(), "conntrack option requires -m conntrack");
            auto& connection = *rule.predicate.connection;
            const auto& value = arg();
            if (opt == "--ctstate") {
                require(!connection.states, "duplicate conntrack state selector");
                connection.states = connection_states(value);
                if (!connection.states) unknown("unsupported conntrack state list " + value);
                connection.invert_states = invert;
            } else if (opt == "--ctdir") {
                require(!connection.direction && (value == "ORIGINAL" || value == "REPLY"),
                        "invalid conntrack direction");
                connection.direction = value == "ORIGINAL" ? Direction::original : Direction::reply;
                connection.invert_direction = invert;
            } else if (opt == "--ctorigdst") {
                connection.original.push_back({Field::destination, parse_prefix(value).range(), invert});
            } else {
                connection.original.push_back({Field::destination_port, input::ports(value), invert});
            }
        } else if (opt == "--comment" || opt == "-c" || opt == "--set-counters") {
            require(!invert, "unexpected metadata negation");
            auto& value = arg();
            if (opt != "--comment") {
                auto& packets = arg();
                require(counters("[" + value + ":" + packets + "]"), "invalid rule counters");
            }
        } else if (opt == "-j" || opt == "--jump" || opt == "-g" || opt == "--goto") {
            require(!invert && !has_target, "invalid or repeated target");
            has_target = true;
            rule.target = arg();
            require(!rule.target.empty(), "empty target");
            if (opt == "-g" || opt == "--goto") rule.action = Action::go_to;
            else if (rule.target == "ACCEPT") rule.action = Action::accept;
            else if (rule.target == "DROP") rule.action = Action::drop;
            else if (rule.target == "REJECT") rule.action = Action::reject;
            else if (rule.target == "RETURN") rule.action = Action::return_;
            else if (rule.target == "DNAT") rule.action = Action::dnat;
            else if (rule.target == "SNAT") rule.action = Action::snat;
            else if (rule.target == "MASQUERADE") rule.action = Action::masquerade;
            else rule.action = Action::jump;
        } else if (opt == "--to-destination" || opt == "--to-source") {
            const auto expected = opt == "--to-destination" ? Action::dnat : Action::snat;
            require(!invert && rule.action == expected && !has_translation,
                    "invalid NAT translation option");
            has_translation = true;
            const auto& value = arg();
            auto colon = value.find(':');
            if (value.starts_with(':') || value.find_first_not_of("0123456789.:") != std::string::npos) {
                unknown("nonconstant NAT endpoint " + value);
            } else {
                rule.address = parse_ipv4(value.substr(0, colon));
                if (colon != std::string::npos) {
                    rule.port = static_cast<Port>(input::number(std::string_view(value).substr(colon + 1), 65535));
                    if (*rule.port == 0) unknown("zero translated transport port");
                }
            }
        } else if (opt == "--reject-with") {
            require(!invert && rule.action == Action::reject && !rejected_with,
                    "invalid reject response option");
            rejected_with = true;
            const auto& mode = arg();
            if (mode != "icmp-port-unreachable") unknown("unsupported reject mode " + mode);
        } else {
            unknown("unsupported expression " + opt);
            break;
        }
        invert = false;
    }
    require(!invert || !rule.uncertainty.empty(), "dangling negation");
    if (port_match && !transport) {
        unknown("port match without positive TCP or UDP protocol");
        // The unknown protocol may have a transport header that this model omits.
        // Keeping these tests would incorrectly rule out every such packet.
        std::erase_if(rule.predicate.headers, [](const Test& term) {
            return term.field == Field::source_port || term.field == Field::destination_port;
        });
    }
    for (auto proto : modules)
        if (transport != proto) unknown("transport module without matching positive protocol");
    if (addrtype && !rule.predicate.local_source && !rule.predicate.local_destination)
        unknown("address type module lacks a supported selector");
    if (rule.predicate.connection) {
        const auto& selector = *rule.predicate.connection;
        require(selector.states || selector.direction || !selector.original.empty() ||
                !rule.uncertainty.empty(), "empty conntrack match");
    }
    if (rule.action == Action::dnat || rule.action == Action::snat) {
        require(has_translation || !rule.uncertainty.empty(), "NAT target requires a translation endpoint");
        if (rule.port && !transport) unknown("NAT port without positive TCP or UDP protocol");
    }
    if (!rule.uncertainty.empty()) rule.action = Action::unknown;
    return rule;
}

bool builtin(std::string_view table, std::string_view chain) {
    if (table == "filter") return chain == "INPUT" || chain == "FORWARD" || chain == "OUTPUT";
    if (table == "nat") return chain == "PREROUTING" || chain == "INPUT" ||
        chain == "OUTPUT" || chain == "POSTROUTING";
    return false;
}

} // namespace

void import_iptables(Node& node, const std::filesystem::path& path) {
    std::istringstream stream(input::read(path));
    std::map<std::string, Table> tables;
    std::optional<Origin> unsupported;
    std::string line, table;
    std::size_t line_number = 0;
    bool committed = false;
    try {
        while (std::getline(stream, line)) {
            ++line_number;
            auto first = line.find_first_not_of(" \t\r");
            if (first == std::string::npos || line[first] == '#') continue;
            const auto words = tokenize(line);
            const auto& head = words.front();
            if (head.starts_with('*')) {
                require(table.empty() && words.size() == 1 && head.size() > 1, "invalid table declaration");
                table = head.substr(1);
                require(tables.try_emplace(table).second, "duplicate table " + table);
            } else if (head == "COMMIT") {
                require(!table.empty() && words.size() == 1, "unexpected COMMIT");
                table.clear();
                committed = true;
            } else {
                require(!table.empty(), "expected iptables-save table declaration");
                auto& chains = tables.at(table).chains;
                if (head.starts_with(':')) {
                    require(head.size() > 1 && words.size() == 3 && counters(words[2]),
                            "invalid chain declaration");
                    const std::string name = head.substr(1);
                    Chain chain;
                    if (words[1] != "-") chain.policy = parse_policy(words[1]);
                    if (table == "filter" || table == "nat")
                        require(chain.policy.has_value() == builtin(table, name),
                                "invalid base/user chain policy for " + name);
                    chain.origin = {path.string(), table + "/" + name, line, line_number};
                    require(chains.emplace(name, std::move(chain)).second, "duplicate chain " + name);
                } else {
                    std::size_t i = counters(head) ? 1 : 0;
                    require(words.size() >= i + 2 && words[i] == "-A", "expected saved append rule");
                    const auto& name = words[i + 1];
                    require(chains.contains(name), "undeclared chain " + name);
                    chains.at(name).rules.push_back(parse_rule(words, i + 2,
                        {path.string(), table + "/" + name, line, line_number}));
                }
            }
        }
        require(table.empty() && committed, "missing COMMIT or empty firewall dump");
    } catch (const std::exception& error) {
        throw std::runtime_error(path.string() + ":" + std::to_string(line_number) + ": " + error.what());
    }

    for (auto& [name, table_data] : tables) {
        for (auto& [chain_name, chain] : table_data.chains) {
            if (name != "filter" && name != "nat") {
                if (!unsupported && (!chain.rules.empty() || chain.policy == Action::drop))
                    unsupported = chain.rules.empty() ? chain.origin : chain.rules.front().origin;
                continue;
            }
            for (auto& rule : chain.rules) {
                if (rule.action != Action::jump && rule.action != Action::go_to) continue;
                auto target = table_data.chains.find(rule.target);
                if (target == table_data.chains.end() || target->second.policy) {
                    rule.uncertainty = "unsupported or invalid target " + rule.target;
                    rule.action = Action::unknown;
                }
            }
        }
    }
    node.tables = std::move(tables);
    node.unsupported_table = std::move(unsupported);
}

} // namespace netproof
